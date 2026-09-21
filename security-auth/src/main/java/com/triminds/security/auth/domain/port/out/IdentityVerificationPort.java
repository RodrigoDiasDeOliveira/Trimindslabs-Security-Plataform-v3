package com.triminds.security.auth.domain.port.out;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.Set;

public interface IdentityVerificationPort {
    Result<VerifiedIdentity, String> verifyCredentials(TenantId tenantId, String username, String password);
    boolean verifyMfaCode(UserId userId, String mfaCode);

    record VerifiedIdentity(
            UserId id,
            TenantId tenantId,
            String email,
            Set<SecurityRole> roles,
            boolean mfaEnabled
    ) {}
}
