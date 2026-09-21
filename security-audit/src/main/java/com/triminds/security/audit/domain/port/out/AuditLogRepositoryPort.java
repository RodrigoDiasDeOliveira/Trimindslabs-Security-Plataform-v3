package com.triminds.security.audit.domain.port.out;

import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.shared.domain.TenantId;

import java.util.List;
import java.util.Optional;

public interface AuditLogRepositoryPort {
    AuditEntry save(AuditEntry entry);
    Optional<AuditEntry> findByTenantAndSequence(TenantId tenantId, long sequence);
    List<AuditEntry> findAllByTenantOrderBySequenceAsc(TenantId tenantId);
    List<AuditEntry> findLatestByTenant(TenantId tenantId, int limit);
}
