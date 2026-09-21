package com.triminds.security.risk.domain.model;

import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Continuous Adaptive Risk & Trust Assessment (CARTA) Result.
 */
public record RiskAssessment(
        UUID assessmentId,
        TenantId tenantId,
        UserId userId,
        int score, // 0 to 100
        String riskLevel, // LOW (0-30), MEDIUM (31-69), HIGH (70-89), CRITICAL (90-100)
        List<RiskVector> triggeredVectors,
        String recommendedAction, // ALLOW, STEP_UP_MFA, THROTTLE, BLOCK
        Instant evaluatedAt
) {
    public static RiskAssessment of(TenantId tenantId, UserId userId, int score, List<RiskVector> vectors) {
        String level;
        String action;
        if (score >= 90) {
            level = "CRITICAL";
            action = "BLOCK";
        } else if (score >= 70) {
            level = "HIGH";
            action = "STEP_UP_MFA";
        } else if (score >= 35) {
            level = "MEDIUM";
            action = "ALLOW";
        } else {
            level = "LOW";
            action = "ALLOW";
        }
        return new RiskAssessment(UUID.randomUUID(), tenantId, userId, score, level, vectors, action, Instant.now());
    }
}
