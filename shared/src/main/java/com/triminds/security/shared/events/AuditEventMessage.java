package com.triminds.security.shared.events;

import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

/**
 * Event published to ingest an immutable audit entry into the SHA-256 monotonic chain.
 */
public record AuditEventMessage(
        UUID eventId,
        UUID tenantId,
        UUID actorId,
        String action,
        String resource,
        String status, // SUCCESS, DENIED, ERROR
        String payloadJson,
        String clientIp,
        Instant timestamp
) implements Serializable {
    public static AuditEventMessage of(UUID tenantId, UUID actorId, String action, String resource, String status, String payloadJson, String clientIp) {
        return new AuditEventMessage(UUID.randomUUID(), tenantId, actorId, action, resource, status, payloadJson, clientIp, Instant.now());
    }
}
