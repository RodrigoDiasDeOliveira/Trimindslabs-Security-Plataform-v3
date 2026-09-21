package com.triminds.security.policy.domain.model;

import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.Map;
import java.util.Set;

/**
 * Subject, Resource, Action, and Environmental Context for Policy Evaluation.
 */
public record EvaluationContext(
        UserId userId,
        TenantId tenantId,
        Set<SecurityRole> roles,
        String action, // CREATE, READ, UPDATE, DELETE, EXECUTE, ADMIN
        String resourceType,
        String resourceId,
        TenantId resourceTenantId,
        String resourceOwnerId,
        int clientRiskScore,
        String clientIp,
        Map<String, Object> environmentAttributes
) {
    public String toCacheKey() {
        return "decision:" + tenantId + ":" + userId + ":" + action + ":" + resourceType + ":" + resourceId;
    }
}
