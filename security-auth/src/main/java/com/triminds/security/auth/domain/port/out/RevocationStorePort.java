package com.triminds.security.auth.domain.port.out;

import com.triminds.security.shared.domain.UserId;

import java.util.UUID;

public interface RevocationStorePort {
    void blacklistJti(UUID jti, long ttlSeconds);
    void registerUserGlobalRevocation(UserId userId);
    boolean isJtiBlacklisted(UUID jti);
}
