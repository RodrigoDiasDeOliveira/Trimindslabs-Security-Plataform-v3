package com.triminds.security.audit.domain.port.in;

import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.audit.domain.model.ChainVerificationResult;
import com.triminds.security.shared.domain.TenantId;

import java.util.List;

public interface VerifyAuditChainUseCase {
    ChainVerificationResult verifyTenantChain(TenantId tenantId);
    List<AuditEntry> getLatestEntries(TenantId tenantId, int limit);
}
