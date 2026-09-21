package com.triminds.security.identity.domain.port.in;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

public interface VerifyCredentialsUseCase {
    record VerifiedIdentity(String id, String tenantId, String email,
                           java.util.Set<String> roles, boolean mfaEnabled) {}

    Result<VerifiedIdentity, String> verifyCredentials(
            TenantId tenantId, String username, String rawPassword);
}
