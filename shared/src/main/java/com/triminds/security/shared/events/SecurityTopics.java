package com.triminds.security.shared.events;

/**
 * Standard Kafka and Event Broker topic constants across the Triminds Security Mesh.
 */
public final class SecurityTopics {

    public static final String POLICY_UPDATED = "triminds.security.policy.updated";
    public static final String ROLE_REVOKED = "triminds.security.role.revoked";
    public static final String AUDIT_LOG_APPEND = "triminds.security.audit.append";
    public static final String RISK_ALERT = "triminds.security.risk.alert";
    public static final String TOKEN_REVOKED = "triminds.security.token.revoked";

    private SecurityTopics() {
    }
}
