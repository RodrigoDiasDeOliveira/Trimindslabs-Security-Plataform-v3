package com.triminds.security.auth.infrastructure.adapter.out.redis;

import com.triminds.security.auth.domain.port.out.RevocationStorePort;
import com.triminds.security.shared.domain.UserId;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Distributed Redis store for token revocation and user session invalidation.
 */
@Component
public class RedisRevocationStoreAdapter implements RevocationStorePort {

    private static final String JTI_BLACKLIST_PREFIX = "tsl:auth:jti:blacklist:";
    private static final String USER_LOGOUT_PREFIX = "tsl:auth:user:revoked:";

    private final StringRedisTemplate redisTemplate;

    public RedisRevocationStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void blacklistJti(UUID jti, long ttlSeconds) {
        if (ttlSeconds > 0 && redisTemplate != null) {
            redisTemplate.opsForValue().set(JTI_BLACKLIST_PREFIX + jti, "1", ttlSeconds, TimeUnit.SECONDS);
        }
    }

    @Override
    public void registerUserGlobalRevocation(UserId userId) {
        if (redisTemplate != null) {
            long epochMilli = Instant.now().toEpochMilli();
            redisTemplate.opsForValue().set(USER_LOGOUT_PREFIX + userId, String.valueOf(epochMilli), 7, TimeUnit.DAYS);
        }
    }

    @Override
    public boolean isJtiBlacklisted(UUID jti) {
        if (redisTemplate == null) {
            return false;
        }
        return Boolean.TRUE.equals(redisTemplate.hasKey(JTI_BLACKLIST_PREFIX + jti));
    }
}
