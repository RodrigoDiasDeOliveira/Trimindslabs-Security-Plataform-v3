package com.triminds.security.risk.service;

import com.triminds.security.risk.application.service.CartaRiskEngineService;
import com.triminds.security.risk.domain.model.RiskAssessment;
import com.triminds.security.risk.domain.port.out.RiskAlertPublisherPort;
import com.triminds.security.risk.domain.port.out.RiskProfileStorePort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.events.RiskAlertEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;

class CartaRiskEngineServiceTest {

    private FakeRiskProfileStore profileStore;
    private FakeRiskAlertPublisher alertPublisher;
    private CartaRiskEngineService riskEngineService;

    @BeforeEach
    void setUp() {
        profileStore = new FakeRiskProfileStore();
        alertPublisher = new FakeRiskAlertPublisher();
        riskEngineService = new CartaRiskEngineService(profileStore, alertPublisher);
        ReflectionTestUtils.setField(riskEngineService, "alertThreshold", 70);
        ReflectionTestUtils.setField(riskEngineService, "impossibleTravelSpeedKmh", 800.0);
    }

    @Test
    @DisplayName("Normal traffic with low velocity has low risk score and triggers no alert")
    void testNormalTrafficLowRisk() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        profileStore.setVelocity(userId, 5); // 5 req/min

        Result<RiskAssessment, String> result = riskEngineService.assessSession(
                tenantId, userId, "192.168.1.10", "Mozilla/5.0", "READ"
        );

        assertThat(result.isSuccess()).isTrue();
        RiskAssessment assessment = result.getValue().get();
        assertThat(assessment.score()).isLessThan(30);
        assertThat(alertPublisher.getAlerts()).isEmpty();
    }

    @Test
    @DisplayName("High request rate triggers VELOCITY_ANOMALY risk penalty")
    void testVelocityAnomalyRisk() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        profileStore.setVelocity(userId, 80); // 80 req/min (> 50 threshold)

        Result<RiskAssessment, String> result = riskEngineService.assessSession(
                tenantId, userId, "192.168.1.10", "Mozilla/5.0", "READ"
        );

        assertThat(result.isSuccess()).isTrue();
        RiskAssessment assessment = result.getValue().get();
        assertThat(assessment.triggeredVectors()).anyMatch(v -> "VELOCITY_ANOMALY".equals(v.vectorType()));
    }

    @Test
    @DisplayName("Impossible travel detection triggers when location changes faster than flight speed")
    void testImpossibleTravelDetection() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();

        // Seed previous location 5 seconds ago at IP "1.1.1.1"
        Instant fiveSecondsAgo = Instant.now().minusSeconds(5);
        profileStore.updateLocation(userId, "1.1.1.1", 50.0, 10.0, fiveSecondsAgo);

        // User now appears at IP "200.200.200.200" with very different coordinates
        Result<RiskAssessment, String> result = riskEngineService.assessSession(
                tenantId, userId, "200.200.200.200", "Mozilla/5.0", "TRANSFER"
        );

        assertThat(result.isSuccess()).isTrue();
        RiskAssessment assessment = result.getValue().get();
        assertThat(assessment.triggeredVectors()).anyMatch(v -> "IMPOSSIBLE_TRAVEL".equals(v.vectorType()));
    }

    @Test
    @DisplayName("Composite high risk score publishes Kafka alert when exceeding alert threshold (>= 70)")
    void testAlertBroadcastOnThresholdBreach() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();

        // Velocity 90 (+40) and Suspicious IP subnet 10.99.1.5 (+35) -> total >= 75 (> 70)
        profileStore.setVelocity(userId, 90);

        Result<RiskAssessment, String> result = riskEngineService.assessSession(
                tenantId, userId, "10.99.1.5", "Curl/8.0", "ADMIN_OP"
        );

        assertThat(result.isSuccess()).isTrue();
        RiskAssessment assessment = result.getValue().get();
        assertThat(assessment.score()).isGreaterThanOrEqualTo(70);

        assertThat(alertPublisher.getAlerts()).hasSize(1);
        RiskAlertEvent alert = alertPublisher.getAlerts().get(0);
        assertThat(alert.tenantId()).isEqualTo(tenantId.value());
        assertThat(alert.userId()).isEqualTo(userId.value());
        assertThat(alert.riskScore()).isEqualTo(assessment.score());
    }

    // --- Fakes ---

    private static class FakeRiskProfileStore implements RiskProfileStorePort {
        private final Map<UserId, UserLocationHistory> locations = new ConcurrentHashMap<>();
        private final Map<UserId, Long> velocities = new ConcurrentHashMap<>();

        public void setVelocity(UserId userId, long velocity) {
            velocities.put(userId, velocity);
        }

        @Override
        public Optional<UserLocationHistory> getLastLocation(UserId userId) {
            return Optional.ofNullable(locations.get(userId));
        }

        @Override
        public void updateLocation(UserId userId, String ip, double lat, double lon, Instant timestamp) {
            locations.put(userId, new UserLocationHistory(ip, lat, lon, timestamp));
        }

        @Override
        public long recordAndGetVelocity(UserId userId) {
            return velocities.getOrDefault(userId, 1L);
        }
    }

    private static class FakeRiskAlertPublisher implements RiskAlertPublisherPort {
        private final List<RiskAlertEvent> alerts = new ArrayList<>();

        @Override
        public synchronized void publishRiskAlert(RiskAlertEvent event) {
            alerts.add(event);
        }

        public synchronized List<RiskAlertEvent> getAlerts() {
            return new ArrayList<>(alerts);
        }
    }
}
