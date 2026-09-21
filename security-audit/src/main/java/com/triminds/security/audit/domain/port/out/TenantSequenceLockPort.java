package com.triminds.security.audit.domain.port.out;

import com.triminds.security.shared.domain.TenantId;

/**
 * Pessimistic tenant sequence locking port to guarantee linear, race-free hash chaining.
 * Addresses Finding SEC-007 (CWE-353 / CWE-362).
 */
public interface TenantSequenceLockPort {
    record SequenceLockState(long currentSequence, String lastEntryHash) {}

    SequenceLockState acquireLockAndGetState(TenantId tenantId, String genesisHash);
    void updateState(TenantId tenantId, long newSequence, String newHash);
}
