package com.triminds.security.shared.domain;

/**
 * Machine-readable, stable, versionable, language-independent security decision reason codes.
 * Adheres to TSL Structured Security Decision standards.
 */
public enum SecurityDecisionReason {
    ACCESS_GRANTED("Access granted according to active organization policy"),
    INVALID_CREDENTIALS("Authentication failed due to invalid credentials"),
    ACCOUNT_DISABLED("Account has been deactivated by administrator"),
    ACCOUNT_LOCKED("Account temporarily locked due to excessive failed attempts"),
    MFA_REQUIRED("Multi-factor authentication challenge required"),
    HIGH_RISK_DETECTED("Adaptive risk engine detected anomalous threat posture"),
    INSUFFICIENT_PERMISSIONS("Identity lacks required organizational roles or privileges"),
    POLICY_DENIED("Access denied by fine-grained OPA / ABAC policy constraints"),
    TOKEN_EXPIRED("Cryptographic token has passed its expiration epoch"),
    TOKEN_REVOKED("Token or user session has been revoked in distributed blacklist"),
    CROSS_TENANT_VIOLATION("Forbidden attempt to access resources across tenant boundaries"),
    PRIVILEGE_ESCALATION_DENIED("Caller cannot assign or assume roles exceeding their authorization level");

    private final String description;

    SecurityDecisionReason(String description) {
        this.description = description;
    }

    public String getDescription() {
        return description;
    }
}
