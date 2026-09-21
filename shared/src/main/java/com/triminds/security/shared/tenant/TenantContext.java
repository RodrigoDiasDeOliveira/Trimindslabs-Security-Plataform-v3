package com.triminds.security.shared.tenant;

import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.io.Serializable;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable security context carrying tenant isolation and user identity bounds.
 */
public record TenantContext(
        TenantId tenantId,
        UserId userId,
        Set<SecurityRole> roles,
        String clientIp,
        String correlationId
) implements Serializable {

    public TenantContext {
        Objects.requireNonNull(tenantId, "TenantId is required for security context");
        roles = roles != null ? Collections.unmodifiableSet(roles) : Collections.emptySet();
    }

    public static TenantContext of(TenantId tenantId, UserId userId, Set<SecurityRole> roles) {
        return new TenantContext(tenantId, userId, roles, "127.0.0.1", null);
    }

    public static TenantContext of(TenantId tenantId, UserId userId, Set<SecurityRole> roles, String clientIp, String correlationId) {
        return new TenantContext(tenantId, userId, roles, clientIp, correlationId);
    }

    public boolean hasRole(SecurityRole role) {
        return roles.contains(role) || roles.contains(SecurityRole.SUPER_ADMIN);
    }

    public boolean isSuperAdmin() {
        return roles.contains(SecurityRole.SUPER_ADMIN);
    }
}
