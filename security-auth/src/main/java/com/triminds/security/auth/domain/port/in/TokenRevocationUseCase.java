package com.triminds.security.auth.domain.port.in;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.UserId;

import java.util.UUID;

public interface TokenRevocationUseCase {
    Result<Void, String> revokeTokenByJti(UUID jti, long remainingTtlSeconds);
    Result<Void, String> revokeAllUserSessions(UserId userId);
}
