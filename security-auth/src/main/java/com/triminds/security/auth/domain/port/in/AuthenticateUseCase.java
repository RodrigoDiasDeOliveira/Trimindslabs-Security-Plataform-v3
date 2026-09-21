package com.triminds.security.auth.domain.port.in;

import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

public interface AuthenticateUseCase {
    /**
     * Legacy/explicit tenant authentication. Kept for controlled multi-tenant
     * administration and compatibility.
     */
    Result<AuthToken, String> authenticateWithPassword(
            TenantId tenantId, String username, String rawPassword, String mfaCode, String clientIp);

    /**
     * Context-resolving authentication. The caller does not provide a Tenant UUID.
     * Identity Service resolves the authoritative security context.
     */
    Result<AuthToken, String> authenticateWithResolvedContext(
            String username, String rawPassword, String mfaCode, String clientIp);

    Result<AuthToken, String> refreshAccessToken(String refreshToken, String clientIp);
}
