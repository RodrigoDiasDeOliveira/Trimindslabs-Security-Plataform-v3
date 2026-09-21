package com.triminds.security.identity.domain.port.in;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.shared.domain.Result;

import java.util.UUID;

public interface RegisterTenantUseCase {
    Result<RegistrationResult, String> register(
            String tenantName,
            String fullName,
            String username,
            String email,
            String rawPassword
    );

    record RegistrationResult(UUID tenantId, Identity adminIdentity) {}
}
