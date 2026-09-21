package com.triminds.security.identity.domain.port.in;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

import java.util.Set;

public interface VerifyCredentialsUseCase {
    record VerifiedIdentity(String id, String organizationId, String tenantId, String email,
                            Set<String> roles, boolean mfaEnabled) {}

    Result<VerifiedIdentity, String> verifyCredentials(TenantId tenantId, String username, String rawPassword);
    Result<VerifiedIdentity, String> verifyCredentials(String username, String rawPassword);
}
