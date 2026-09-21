package com.triminds.security.audit.application.service;

import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.audit.domain.model.ChainVerificationResult;
import com.triminds.security.audit.domain.port.in.AppendAuditEventUseCase;
import com.triminds.security.audit.domain.port.in.VerifyAuditChainUseCase;
import com.triminds.security.audit.domain.port.out.AuditLogRepositoryPort;
import com.triminds.security.audit.domain.port.out.TenantSequenceLockPort;
import com.triminds.security.shared.crypto.CryptoUtils;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Immutable SHA-256 Monotonic Audit Chain Service.
 * Fully addresses Finding SEC-007 and ADR-0007.
 */
@Service
public class AuditChainService implements AppendAuditEventUseCase, VerifyAuditChainUseCase {

    private static final Logger log = LoggerFactory.getLogger(AuditChainService.class);

    private final AuditLogRepositoryPort auditLogRepositoryPort;
    private final TenantSequenceLockPort sequenceLockPort;

    @Value("${triminds.audit.genesis-hash:0000000000000000000000000000000000000000000000000000000000000000}")
    private String genesisHash;

    public AuditChainService(AuditLogRepositoryPort auditLogRepositoryPort, TenantSequenceLockPort sequenceLockPort) {
        this.auditLogRepositoryPort = auditLogRepositoryPort;
        this.sequenceLockPort = sequenceLockPort;
    }

    @Override
    @Transactional(isolation = Isolation.READ_COMMITTED)
    public Result<AuditEntry, String> appendEvent(TenantId tenantId, UserId actorId, String action, String resource, String status, String payloadJson, String clientIp) {
        try {
            // 1. Acquire Pessimistic Row Lock on Tenant Sequence record (eliminates race condition SEC-007)
            TenantSequenceLockPort.SequenceLockState lockState = sequenceLockPort.acquireLockAndGetState(tenantId, genesisHash);

            long nextSequence = lockState.currentSequence() + 1;
            String prevHash = lockState.lastEntryHash();
            Instant now = Instant.now();

            // 2. Compute cryptographically chained SHA-256 hash
            String currentHash = AuditEntry.computeHash(
                    nextSequence,
                    tenantId.toString(),
                    actorId.toString(),
                    action,
                    resource,
                    status,
                    payloadJson,
                    clientIp,
                    now,
                    prevHash
            );

            AuditEntry entry = new AuditEntry(
                    UUID.randomUUID(),
                    tenantId,
                    nextSequence,
                    actorId,
                    action,
                    resource,
                    status,
                    payloadJson,
                    clientIp,
                    now,
                    prevHash,
                    currentHash
            );

            // 3. Persist audit log entry
            AuditEntry saved = auditLogRepositoryPort.save(entry);

            // 4. Update tenant sequence lock state with new sequence number and hash
            sequenceLockPort.updateState(tenantId, nextSequence, currentHash);

            log.info("Appended audit block #{} for tenant {} with hash {}", nextSequence, tenantId, currentHash);
            return Result.success(saved);
        } catch (Exception e) {
            log.error("Failed to append cryptographic audit entry for tenant {}", tenantId, e);
            return Result.failure("Audit chain append failed: " + e.getMessage());
        }
    }

    @Override
    @Transactional(readOnly = true)
    public ChainVerificationResult verifyTenantChain(TenantId tenantId) {
        List<AuditEntry> entries = auditLogRepositoryPort.findAllByTenantOrderBySequenceAsc(tenantId);
        if (entries.isEmpty()) {
            return ChainVerificationResult.valid(0, List.of());
        }

        String expectedPrevHash = genesisHash;
        List<Long> verifiedSeqs = new ArrayList<>();

        for (AuditEntry entry : entries) {
            // Check previous hash pointer linkage
            if (!CryptoUtils.constantTimeEquals(entry.previousHash(), expectedPrevHash)) {
                return ChainVerificationResult.corrupted(entry.sequenceNumber(),
                        "Broken chain pointer at sequence #" + entry.sequenceNumber() + ": Expected prevHash " + expectedPrevHash + " but found " + entry.previousHash());
            }

            // Recompute SHA-256 hash and verify against stored currentHash
            String recomputedHash = AuditEntry.computeHash(
                    entry.sequenceNumber(),
                    entry.tenantId().toString(),
                    entry.actorId().toString(),
                    entry.action(),
                    entry.resource(),
                    entry.status(),
                    entry.payloadJson(),
                    entry.clientIp(),
                    entry.timestamp(),
                    entry.previousHash()
            );

            if (!CryptoUtils.constantTimeEquals(entry.currentHash(), recomputedHash)) {
                return ChainVerificationResult.corrupted(entry.sequenceNumber(),
                        "Cryptographic hash mismatch at sequence #" + entry.sequenceNumber() + ": Hash recalculation failed (tampering detected)");
            }

            expectedPrevHash = entry.currentHash();
            verifiedSeqs.add(entry.sequenceNumber());
        }

        return ChainVerificationResult.valid(entries.size(), verifiedSeqs);
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditEntry> getLatestEntries(TenantId tenantId, int limit) {
        return auditLogRepositoryPort.findLatestByTenant(tenantId, limit);
    }
}
