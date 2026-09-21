package com.triminds.security.shared.events;

import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

/**
 * Event published when CARTA Engine detects anomaly or high risk score.
 */
public record RiskAlertEvent(
        UUID alertId,
        UUID tenantId,
        UUID userId,
        int riskScore,
        String riskLevel, // LOW, MEDIUM, HIGH, CRITICAL
        String triggerReason,
        String clientIp,
        Instant timestamp
) implements Serializable {
    public static RiskAlertEvent of(UUID tenantId, UUID userId, int score, String level, String reason, String ip) {
        return new RiskAlertEvent(UUID.randomUUID(), tenantId, userId, score, level, reason, ip, Instant.now());
    }
}
