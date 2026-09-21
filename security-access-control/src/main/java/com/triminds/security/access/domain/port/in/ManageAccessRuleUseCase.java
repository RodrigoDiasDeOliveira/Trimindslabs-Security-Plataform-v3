package com.triminds.security.access.domain.port.in;

import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

import java.util.List;
import java.util.UUID;

public interface ManageAccessRuleUseCase {
    Result<AccessRule, String> createRule(AccessRule rule, String createdBy);
    Result<Void, String> deleteRule(TenantId tenantId, UUID ruleId, String deletedBy);
    List<AccessRule> listRulesByTenant(TenantId tenantId);
}
