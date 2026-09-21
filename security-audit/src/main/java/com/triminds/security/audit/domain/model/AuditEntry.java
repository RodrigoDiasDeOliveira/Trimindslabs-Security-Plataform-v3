package com.triminds.security.audit.domain.model;

import com.triminds.security.shared.crypto.CryptoUtils;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.UUID;

/**
 * Immutable Audit Entry with Monotonic Sequence and Cryptographic Hashes.
 * Adheres to ADR-0007.
 */
public record AuditEntry(
        UUID id,
        TenantId tenantId,
        long sequenceNumber,
        UserId actorId,
        String action,
        String resource,
        String status,
        String payloadJson,
        String clientIp,
        Instant timestamp,
        String previousHash,
        String currentHash
) {
    public static String computeHash(long seq, String tenantId, String actorId, String action, String resource, String status, String payload, String ip, Instant ts, String prevHash) {
        String canonicalString = seq + ":" + tenantId + ":" + actorId + ":" + action + ":" + resource + ":" + status + ":" + payload + ":" + ip + ":" + ts.toEpochMilli() + ":" + prevHash;
        return CryptoUtils.sha256(canonicalString);
    }
}
