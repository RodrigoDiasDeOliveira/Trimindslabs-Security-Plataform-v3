package com.triminds.security.policy.domain.model;

import java.time.Instant;
import java.util.Map;

/**
 * Result of PBAC/ABAC policy evaluation.
 */
public record PolicyDecision(
        boolean allowed,
        String decisionId,
        String reason,
        int evaluatedRiskScore,
        Map<String, Object> obligations,
        Instant timestamp
) {
    public static PolicyDecision allow(String reason, int riskScore) {
        return new PolicyDecision(true, java.util.UUID.randomUUID().toString(), reason, riskScore, Map.of(), Instant.now());
    }

    public static PolicyDecision deny(String reason, int riskScore) {
        return new PolicyDecision(false, java.util.UUID.randomUUID().toString(), reason, riskScore, Map.of(), Instant.now());
    }
}
