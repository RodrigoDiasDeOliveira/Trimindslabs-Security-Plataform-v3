package com.triminds.security.risk.application.service;

import com.triminds.security.risk.domain.model.RiskAssessment;
import com.triminds.security.risk.domain.model.RiskVector;
import com.triminds.security.risk.domain.port.in.AssessRiskUseCase;
import com.triminds.security.risk.domain.port.out.RiskAlertPublisherPort;
import com.triminds.security.risk.domain.port.out.RiskProfileStorePort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.events.RiskAlertEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Continuous Adaptive Risk and Trust Assessment (CARTA) Behavioral Analysis Service.
 */
@Service
public class CartaRiskEngineService implements AssessRiskUseCase {

    private static final Logger log = LoggerFactory.getLogger(CartaRiskEngineService.class);

    private final RiskProfileStorePort profileStorePort;
    private final RiskAlertPublisherPort alertPublisherPort;

    @Value("${triminds.risk.carta.alert-threshold:70}")
    private int alertThreshold;

    @Value("${triminds.risk.carta.impossible-travel-speed-kmh:800}")
    private double impossibleTravelSpeedKmh;

    public CartaRiskEngineService(RiskProfileStorePort profileStorePort, RiskAlertPublisherPort alertPublisherPort) {
        this.profileStorePort = profileStorePort;
        this.alertPublisherPort = alertPublisherPort;
    }

    @Override
    public Result<RiskAssessment, String> assessSession(TenantId tenantId, UserId userId, String clientIp, String userAgent, String action) {
        List<RiskVector> vectors = new ArrayList<>();
        int compositeScore = 0;

        // 1. Check Request Velocity (Burst anomaly)
        long rpm = profileStorePort.recordAndGetVelocity(userId);
        if (rpm > 50) {
            int velocityPenalty = Math.min(40, (int) (rpm - 50));
            vectors.add(new RiskVector("VELOCITY_ANOMALY", velocityPenalty, "High request rate: " + rpm + " req/min"));
            compositeScore += velocityPenalty;
        }

        // 2. Check Impossible Travel
        double currentLat = resolveLatitude(clientIp);
        double currentLon = resolveLongitude(clientIp);
        Instant now = Instant.now();

        Optional<RiskProfileStorePort.UserLocationHistory> lastLoc = profileStorePort.getLastLocation(userId);
        if (lastLoc.isPresent()) {
            RiskProfileStorePort.UserLocationHistory prev = lastLoc.get();
            double distanceKm = haversineDistance(prev.latitude(), prev.longitude(), currentLat, currentLon);
            long elapsedSeconds = Math.max(1, Duration.between(prev.timestamp(), now).getSeconds());
            double speedKmh = (distanceKm / elapsedSeconds) * 3600.0;

            if (speedKmh > impossibleTravelSpeedKmh && distanceKm > 300) {
                vectors.add(new RiskVector("IMPOSSIBLE_TRAVEL", 55,
                        String.format("Traveled %.0f km in %d sec (%.0f km/h) from IP %s to %s", distanceKm, elapsedSeconds, speedKmh, prev.lastIp(), clientIp)));
                compositeScore += 55;
            }
        }

        // Update location history in background store
        profileStorePort.updateLocation(userId, clientIp, currentLat, currentLon, now);

        // 3. Check Off-Hours Access (Between 01:00 and 05:00 UTC)
        LocalTime timeUtc = LocalTime.now(ZoneOffset.UTC);
        if (timeUtc.isAfter(LocalTime.of(1, 0)) && timeUtc.isBefore(LocalTime.of(5, 0))) {
            vectors.add(new RiskVector("UNUSUAL_HOURS", 15, "Activity during off-hours window (01:00-05:00 UTC)"));
            compositeScore += 15;
        }

        // 4. IP Range / Known Tor / Suspicious Proxy heuristics
        if (clientIp.startsWith("10.99.") || clientIp.startsWith("198.51.")) {
            vectors.add(new RiskVector("IP_REPUTATION", 35, "Suspicious egress proxy subnet detected"));
            compositeScore += 35;
        }

        int normalizedScore = Math.min(100, compositeScore);
        RiskAssessment assessment = RiskAssessment.of(tenantId, userId, normalizedScore, vectors);

        // If score breaches alert threshold, broadcast alert via Kafka
        if (normalizedScore >= alertThreshold) {
            log.warn("CARTA Alert triggered for User {} in Tenant {}. Score: {}, Level: {}", userId, tenantId, normalizedScore, assessment.riskLevel());
            alertPublisherPort.publishRiskAlert(RiskAlertEvent.of(
                    tenantId.value(),
                    userId.value(),
                    normalizedScore,
                    assessment.riskLevel(),
                    vectors.isEmpty() ? "Threshold exceeded" : vectors.get(0).description(),
                    clientIp
            ));
        }

        return Result.success(assessment);
    }

    private double resolveLatitude(String ip) {
        // Deterministic hash coordinates for demo simulation
        return (Math.abs(ip.hashCode()) % 18000) / 100.0 - 90.0;
    }

    private double resolveLongitude(String ip) {
        return (Math.abs(ip.hashCode() * 31) % 36000) / 100.0 - 180.0;
    }

    private double haversineDistance(double lat1, double lon1, double lat2, double lon2) {
        final int R = 6371; // Earth radius in KM
        double latDistance = Math.toRadians(lat2 - lat1);
        double lonDistance = Math.toRadians(lon2 - lon1);
        double a = Math.sin(latDistance / 2) * Math.sin(latDistance / 2)
                + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2))
                * Math.sin(lonDistance / 2) * Math.sin(lonDistance / 2);
        double c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
        return R * c;
    }
}
