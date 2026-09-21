package com.triminds.security.shared.domain;

import java.util.Collections;
import java.util.Objects;
import java.util.Set;

/**
 * Verified Security Context derived strictly from authenticated token / gateway assertions.
 * Enforces Zero Trust boundary checks and prevents client-supplied privilege escalation.
 */
public record SecurityContext(
        UserId userId,
        TenantId tenantId,
        Set<SecurityRole> roles,
        boolean mfaVerified,
        String clientIp
) {
    public SecurityContext {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        roles = roles != null ? Collections.unmodifiableSet(Set.copyOf(roles)) : Collections.emptySet();
    }

    public static SecurityContext of(UserId userId, TenantId tenantId, Set<SecurityRole> roles) {
        return new SecurityContext(userId, tenantId, roles, false, "127.0.0.1");
    }

    public static SecurityContext of(UserId userId, TenantId tenantId, Set<SecurityRole> roles, boolean mfa, String ip) {
        return new SecurityContext(userId, tenantId, roles, mfa, ip);
    }

    public boolean hasRole(SecurityRole role) {
        return roles.contains(role);
    }

    public boolean isSuperAdmin() {
        return roles.contains(SecurityRole.SUPER_ADMIN);
    }

    public boolean isTenantAdmin() {
        return isSuperAdmin() || roles.contains(SecurityRole.TENANT_ADMIN) || roles.contains(SecurityRole.SECURITY_ADMIN);
    }

    /**
     * Asserts whether the actor is authorized to administer the target tenant.
     * Prevents cross-tenant administration (IDOR/BOLA).
     */
    public boolean canAdministerTenant(TenantId targetTenant) {
        if (isSuperAdmin()) {
            return true;
        }
        return this.tenantId.equals(targetTenant) && isTenantAdmin();
    }

    /**
     * Prevents privilege escalation: an administrator can only assign roles
     * that have equal or lower precedence than their own highest role.
     */
    public boolean canAssignRole(SecurityRole targetRole) {
        if (isSuperAdmin()) {
            return true;
        }
        int actorMaxPrecedence = roles.stream()
                .mapToInt(SecurityRole::getPrecedence)
                .max()
                .orElse(0);

        return actorMaxPrecedence >= targetRole.getPrecedence();
    }
}
