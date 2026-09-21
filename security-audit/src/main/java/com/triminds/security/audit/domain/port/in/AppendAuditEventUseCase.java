package com.triminds.security.audit.domain.port.in;

import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

public interface AppendAuditEventUseCase {
    Result<AuditEntry, String> appendEvent(TenantId tenantId, UserId actorId, String action, String resource, String status, String payloadJson, String clientIp);
}
