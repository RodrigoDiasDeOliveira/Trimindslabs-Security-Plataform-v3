package com.triminds.security.identity.domain.port.in;

import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.UserId;

public interface VerifyMfaUseCase {
    Result<Boolean, String> verifyTotp(UserId identityId, String code);
    Result<String, String> enrollTotp(UserId identityId);
}
