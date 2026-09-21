package com.triminds.security.shared.domain;

import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;

/**
 * TSL Structured Security Decision Contract.
 * Replaces primitive booleans with machine-readable, auditable, and actionable responses.
 */
public record StructuredSecurityDecision(
        boolean allowed,
        SecurityDecisionReason reasonCode,
        String action, // PROCEED, CONTACT_ADMIN, STEP_UP_MFA, RETRY_AFTER, TERMINATE_SESSION
        String decisionId,
        String policyId,
        String policyVersion,
        int evaluatedRiskScore,
        Map<String, Object> obligations,
        String auditReference,
        Instant timestamp,
        Instant expiresAt
) {
    public StructuredSecurityDecision {
        obligations = obligations != null ? Collections.unmodifiableMap(obligations) : Collections.emptyMap();
    }

    public static StructuredSecurityDecision allow(String policyId, int riskScore, String auditRef) {
        return new StructuredSecurityDecision(
                true,
                SecurityDecisionReason.ACCESS_GRANTED,
                "PROCEED",
                UUID.randomUUID().toString(),
                policyId,
                "2.4.0",
                riskScore,
                Map.of(),
                auditRef,
                Instant.now(),
                Instant.now().plusSeconds(900)
        );
    }

    public static StructuredSecurityDecision deny(SecurityDecisionReason reasonCode, String action, String policyId, int riskScore, String auditRef) {
        return new StructuredSecurityDecision(
                false,
                reasonCode,
                action != null ? action : "NONE",
                UUID.randomUUID().toString(),
                policyId,
                "2.4.0",
                riskScore,
                Map.of(),
                auditRef,
                Instant.now(),
                null
        );
    }

    public static StructuredSecurityDecision challengeMfa(String policyId, int riskScore, String auditRef) {
        return new StructuredSecurityDecision(
                false,
                SecurityDecisionReason.MFA_REQUIRED,
                "STEP_UP_MFA",
                UUID.randomUUID().toString(),
                policyId,
                "2.4.0",
                riskScore,
                Map.of("mfa_type", "TOTP_OR_WEBAUTHN"),
                auditRef,
                Instant.now(),
                null
        );
    }
}
