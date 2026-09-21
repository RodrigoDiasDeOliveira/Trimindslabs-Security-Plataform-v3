package com.triminds.security.audit.service;

import com.triminds.security.audit.application.service.AuditChainService;
import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.audit.domain.model.ChainVerificationResult;
import com.triminds.security.audit.domain.port.out.AuditLogRepositoryPort;
import com.triminds.security.audit.domain.port.out.TenantSequenceLockPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

class AuditChainServiceTest {

    private FakeAuditLogRepository auditLogRepo;
    private FakeTenantSequenceLock sequenceLock;
    private AuditChainService auditChainService;

    private static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    @BeforeEach
    void setUp() {
        auditLogRepo = new FakeAuditLogRepository();
        sequenceLock = new FakeTenantSequenceLock();
        auditChainService = new AuditChainService(auditLogRepo, sequenceLock);
        ReflectionTestUtils.setField(auditChainService, "genesisHash", GENESIS_HASH);
    }

    @Test
    @DisplayName("Successfully appends cryptographic audit entries and validates chain integrity")
    void testAppendAndVerifyIntactChain() {
        TenantId tenantId = TenantId.random();
        UserId actor = UserId.random();

        Result<AuditEntry, String> res1 = auditChainService.appendEvent(tenantId, actor, "USER_LOGIN", "AUTH_SVC", "SUCCESS", "{\"ip\":\"10.0.0.1\"}", "10.0.0.1");
        Result<AuditEntry, String> res2 = auditChainService.appendEvent(tenantId, actor, "ROLE_ASSIGN", "IAM_SVC", "SUCCESS", "{\"role\":\"ADMIN\"}", "10.0.0.1");
        Result<AuditEntry, String> res3 = auditChainService.appendEvent(tenantId, actor, "POLICY_EVAL", "PDP_SVC", "PERMIT", "{\"rule\":\"allow_all\"}", "10.0.0.1");

        assertThat(res1.isSuccess()).isTrue();
        assertThat(res2.isSuccess()).isTrue();
        assertThat(res3.isSuccess()).isTrue();

        AuditEntry entry1 = res1.getValue().get();
        AuditEntry entry2 = res2.getValue().get();
        AuditEntry entry3 = res3.getValue().get();

        // Sequence numbers must be strictly monotonic
        assertThat(entry1.sequenceNumber()).isEqualTo(1L);
        assertThat(entry2.sequenceNumber()).isEqualTo(2L);
        assertThat(entry3.sequenceNumber()).isEqualTo(3L);

        // Previous hash chaining verification
        assertThat(entry1.previousHash()).isEqualTo(GENESIS_HASH);
        assertThat(entry2.previousHash()).isEqualTo(entry1.currentHash());
        assertThat(entry3.previousHash()).isEqualTo(entry2.currentHash());

        // Full chain cryptographic verification
        ChainVerificationResult verification = auditChainService.verifyTenantChain(tenantId);
        assertThat(verification.valid()).isTrue();
        assertThat(verification.totalEntriesVerified()).isEqualTo(3);
        assertThat(verification.verifiedSequences()).containsExactly(1L, 2L, 3L);
    }

    @Test
    @DisplayName("Detects tampering when payload content of a block is modified in storage")
    void testDetectPayloadTampering() {
        TenantId tenantId = TenantId.random();
        UserId actor = UserId.random();

        auditChainService.appendEvent(tenantId, actor, "TRANSFER_FUNDS", "BANK_SVC", "SUCCESS", "{\"amount\":100}", "10.0.0.1");
        auditChainService.appendEvent(tenantId, actor, "TRANSFER_FUNDS", "BANK_SVC", "SUCCESS", "{\"amount\":200}", "10.0.0.1");

        // Tamper with entry #2 in storage (change payload from 200 to 999999 without updating SHA-256 hash)
        AuditEntry originalEntry2 = auditLogRepo.findBySequence(tenantId, 2L);
        AuditEntry tamperedEntry2 = new AuditEntry(
                originalEntry2.id(),
                originalEntry2.tenantId(),
                originalEntry2.sequenceNumber(),
                originalEntry2.actorId(),
                originalEntry2.action(),
                originalEntry2.resource(),
                originalEntry2.status(),
                "{\"amount\":999999}", // TAMPERED!
                originalEntry2.clientIp(),
                originalEntry2.timestamp(),
                originalEntry2.previousHash(),
                originalEntry2.currentHash()
        );
        auditLogRepo.replace(tamperedEntry2);

        ChainVerificationResult verification = auditChainService.verifyTenantChain(tenantId);
        assertThat(verification.valid()).isFalse();
        assertThat(verification.corruptedSequenceNumber()).isEqualTo(2L);
        assertThat(verification.errorMessage()).contains("Cryptographic hash mismatch");
    }

    @Test
    @DisplayName("Detects broken chain pointer when an entry's previousHash is tampered")
    void testDetectBrokenChainPointer() {
        TenantId tenantId = TenantId.random();
        UserId actor = UserId.random();

        auditChainService.appendEvent(tenantId, actor, "ACTION_1", "RES", "SUCCESS", "{}", "127.0.0.1");
        auditChainService.appendEvent(tenantId, actor, "ACTION_2", "RES", "SUCCESS", "{}", "127.0.0.1");

        // Tamper with previous hash pointer of block 2
        AuditEntry entry2 = auditLogRepo.findBySequence(tenantId, 2L);
        AuditEntry brokenLink = new AuditEntry(
                entry2.id(),
                entry2.tenantId(),
                entry2.sequenceNumber(),
                entry2.actorId(),
                entry2.action(),
                entry2.resource(),
                entry2.status(),
                entry2.payloadJson(),
                entry2.clientIp(),
                entry2.timestamp(),
                "0000000000000000000000000000000000000000000000000000000000000BAD", // BROKEN POINTER
                entry2.currentHash()
        );
        auditLogRepo.replace(brokenLink);

        ChainVerificationResult verification = auditChainService.verifyTenantChain(tenantId);
        assertThat(verification.valid()).isFalse();
        assertThat(verification.corruptedSequenceNumber()).isEqualTo(2L);
        assertThat(verification.errorMessage()).contains("Broken chain pointer");
    }

    @Test
    @DisplayName("Empty audit log validates as intact with 0 blocks")
    void testEmptyChainValid() {
        TenantId tenantId = TenantId.random();
        ChainVerificationResult verification = auditChainService.verifyTenantChain(tenantId);

        assertThat(verification.valid()).isTrue();
        assertThat(verification.totalEntriesVerified()).isEqualTo(0);
    }

    // --- In-Memory Fakes ---

    private static class FakeAuditLogRepository implements AuditLogRepositoryPort {
        private final Map<TenantId, List<AuditEntry>> store = new ConcurrentHashMap<>();

        @Override
        public AuditEntry save(AuditEntry entry) {
            store.computeIfAbsent(entry.tenantId(), k -> new ArrayList<>()).add(entry);
            return entry;
        }

        @Override
        public Optional<AuditEntry> findByTenantAndSequence(TenantId tenantId, long sequence) {
            return Optional.ofNullable(findBySequence(tenantId, sequence));
        }

        @Override
        public List<AuditEntry> findAllByTenantOrderBySequenceAsc(TenantId tenantId) {
            return new ArrayList<>(store.getOrDefault(tenantId, Collections.emptyList()));
        }

        @Override
        public List<AuditEntry> findLatestByTenant(TenantId tenantId, int limit) {
            List<AuditEntry> list = findAllByTenantOrderBySequenceAsc(tenantId);
            Collections.reverse(list);
            return list.stream().limit(limit).collect(Collectors.toList());
        }

        public AuditEntry findBySequence(TenantId tenantId, long sequence) {
            return store.getOrDefault(tenantId, Collections.emptyList()).stream()
                    .filter(e -> e.sequenceNumber() == sequence)
                    .findFirst()
                    .orElse(null);
        }

        public void replace(AuditEntry entry) {
            List<AuditEntry> list = store.get(entry.tenantId());
            for (int i = 0; i < list.size(); i++) {
                if (list.get(i).sequenceNumber() == entry.sequenceNumber()) {
                    list.set(i, entry);
                    return;
                }
            }
        }
    }

    private static class FakeTenantSequenceLock implements TenantSequenceLockPort {
        private final Map<TenantId, SequenceLockState> states = new ConcurrentHashMap<>();

        @Override
        public synchronized SequenceLockState acquireLockAndGetState(TenantId tenantId, String genesisHash) {
            return states.computeIfAbsent(tenantId, t -> new SequenceLockState(0L, genesisHash));
        }

        @Override
        public synchronized void updateState(TenantId tenantId, long newSequence, String newCurrentHash) {
            states.put(tenantId, new SequenceLockState(newSequence, newCurrentHash));
        }
    }
}
