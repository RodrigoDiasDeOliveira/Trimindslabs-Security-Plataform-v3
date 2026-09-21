package com.triminds.security.identity.domain.port.out;

import com.triminds.security.shared.domain.UserId;

import java.time.Duration;

/**
 * Port for Redis MFA Anti-Replay Cache and Brute-Force Attempt Rate Limiting.
 * Addresses SEC-004 (CWE-307 / CWE-294).
 */
public interface RedisMfaPort {
    boolean isTokenConsumed(String replayKey);
    void markTokenConsumed(String replayKey, long ttlSeconds);
    long incrementFailedAttempts(UserId identityId, Duration window);
    void resetFailedAttempts(UserId identityId);
    boolean isLockedOut(UserId identityId);
}
