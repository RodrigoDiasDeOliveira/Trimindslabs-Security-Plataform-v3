package com.triminds.security.auth.domain.port.out;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.Set;

public interface IdentityVerificationPort {
    Result<VerifiedIdentity, String> verifyCredentials(TenantId tenantId, String username, String password);

    /**
     * Resolves the security context from server-side identity data.
     * No tenant identifier is accepted from the client.
     */
    Result<VerifiedIdentity, String> verifyCredentials(String username, String password);

    boolean verifyMfaCode(UserId userId, String mfaCode);

    record VerifiedIdentity(
            UserId id,
            OrganizationId organizationId,
            TenantId tenantId,
            String email,
            Set<SecurityRole> roles,
            boolean mfaEnabled
    ) {}
}
