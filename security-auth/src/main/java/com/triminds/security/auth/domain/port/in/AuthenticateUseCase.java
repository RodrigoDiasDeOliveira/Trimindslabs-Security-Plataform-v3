package com.triminds.security.auth.domain.port.in;

import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;

public interface AuthenticateUseCase {
    Result<AuthToken, String> authenticateWithPassword(TenantId tenantId, String username, String rawPassword, String mfaCode, String clientIp);
    Result<AuthToken, String> refreshAccessToken(String refreshToken, String clientIp);
}
