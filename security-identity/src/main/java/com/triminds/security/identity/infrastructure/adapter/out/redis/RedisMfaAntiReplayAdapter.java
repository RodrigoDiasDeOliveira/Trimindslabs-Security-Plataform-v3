package com.triminds.security.identity.infrastructure.adapter.out.redis;

import com.triminds.security.identity.domain.port.out.RedisMfaPort;
import com.triminds.security.shared.domain.UserId;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Redis Adapter for MFA Anti-Replay Tokens and Lockout Tracking.
 * Remediates SEC-004.
 */
@Component
public class RedisMfaAntiReplayAdapter implements RedisMfaPort {

    private static final String ATTEMPTS_PREFIX = "mfa:attempts:";
    private final StringRedisTemplate redisTemplate;

    @Value("${triminds.identity.mfa.totp.max-consecutive-attempts:5}")
    private int maxConsecutiveAttempts;

    public RedisMfaAntiReplayAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public boolean isTokenConsumed(String replayKey) {
        return Boolean.TRUE.equals(redisTemplate.hasKey(replayKey));
    }

    @Override
    public void markTokenConsumed(String replayKey, long ttlSeconds) {
        redisTemplate.opsForValue().set(replayKey, "1", ttlSeconds, TimeUnit.SECONDS);
    }

    @Override
    public long incrementFailedAttempts(UserId identityId, Duration window) {
        String key = ATTEMPTS_PREFIX + identityId;
        Long count = redisTemplate.opsForValue().increment(key);
        if (count != null && count == 1) {
            redisTemplate.expire(key, window);
        }
        return count != null ? count : 1;
    }

    @Override
    public void resetFailedAttempts(UserId identityId) {
        redisTemplate.delete(ATTEMPTS_PREFIX + identityId);
    }

    @Override
    public boolean isLockedOut(UserId identityId) {
        String key = ATTEMPTS_PREFIX + identityId;
        String val = redisTemplate.opsForValue().get(key);
        if (val == null) return false;
        try {
            return Long.parseLong(val) >= maxConsecutiveAttempts;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
