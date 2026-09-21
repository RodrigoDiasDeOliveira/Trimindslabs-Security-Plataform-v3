package com.triminds.security.identity.domain.port.in;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;

import java.util.Set;

public interface RegisterIdentityUseCase {
    Result<Identity, String> register(TenantId tenantId, String username, String email, String rawPassword, Set<SecurityRole> roles);
}
