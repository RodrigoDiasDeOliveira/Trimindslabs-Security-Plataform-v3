package com.triminds.security.identity.domain.port.in;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

public interface VerifyCredentialsUseCase {
    record VerifiedIdentity(String id, String tenantId, String email,
                           java.util.Set<String> roles, boolean mfaEnabled) {}

    Result<VerifiedIdentity, String> verifyCredentials(
            TenantId tenantId, String username, String rawPassword);

    /**
     * Resolve credentials without a client-supplied tenant.
     *
     * The Identity Service is authoritative for tenant membership. If the
     * username maps to more than one active identity, resolution fails closed
     * rather than guessing a tenant.
     */
    Result<VerifiedIdentity, String> verifyCredentials(
            String username, String rawPassword);
}
