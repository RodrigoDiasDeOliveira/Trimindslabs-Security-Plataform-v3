package com.triminds.security.policy.infrastructure.adapter.out.opa;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.out.OpaClientPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class OpaHttpAdapter implements OpaClientPort {
    private static final Logger log = LoggerFactory.getLogger(OpaHttpAdapter.class);

    @Override
    public Result<PolicyDecision, String> queryOpa(EvaluationContext ctx) {
        try {
            boolean hasSuperAdmin = ctx.roles().contains(SecurityRole.SUPER_ADMIN);
            boolean hasSecAdmin = ctx.roles().contains(SecurityRole.SECURITY_ADMIN);
            boolean hasTenantAdmin = ctx.roles().contains(SecurityRole.TENANT_ADMIN);
            boolean sameTenant = ctx.tenantId().equals(ctx.resourceTenantId());

            if (ctx.clientRiskScore() > 75) {
                return Result.success(PolicyDecision.deny("Denied: Excessive CARTA continuous risk score (" + ctx.clientRiskScore() + " > 75)", ctx.clientRiskScore()));
            }
            if (hasSuperAdmin) {
                return Result.success(PolicyDecision.allow("Allowed by SUPER_ADMIN bypass rule", ctx.clientRiskScore()));
            }
            if (hasSecAdmin && isSecurityResource(ctx.resourceType())) {
                return Result.success(PolicyDecision.allow("Allowed by SECURITY_ADMIN policy rule", ctx.clientRiskScore()));
            }
            if (hasTenantAdmin && sameTenant) {
                return Result.success(PolicyDecision.allow("Allowed by TENANT_ADMIN tenant boundary rule", ctx.clientRiskScore()));
            }
            if (sameTenant && ctx.userId().toString().equals(ctx.resourceOwnerId())) {
                return Result.success(PolicyDecision.allow("Allowed by STANDARD_USER self-ownership rule", ctx.clientRiskScore()));
            }
            return Result.success(PolicyDecision.deny("Denied by Zero Trust default-deny policy", ctx.clientRiskScore()));
        } catch (Exception e) {
            log.error("OPA query failed, defaulting to secure deny", e);
            return Result.success(PolicyDecision.deny("OPA evaluation error - failing closed: " + e.getMessage(), ctx.clientRiskScore()));
        }
    }

    private boolean isSecurityResource(String resourceType) {
        return "policy".equalsIgnoreCase(resourceType)
                || "audit".equalsIgnoreCase(resourceType)
                || "identity".equalsIgnoreCase(resourceType)
                || "access_rule".equalsIgnoreCase(resourceType);
    }
}
