package com.triminds.security.gateway.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.ReactiveRedisOperations;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;

/**
 * Service to evaluate real-time distributed token revocation status via Reactive Redis.
 * Mitigates CWE-613 / SEC-005.
 */
@Service
public class TokenRevocationService {

    private static final Logger log = LoggerFactory.getLogger(TokenRevocationService.class);
    private static final String JTI_BLACKLIST_PREFIX = "token:blacklist:jti:";
    private static final String USER_LOGOUT_PREFIX = "token:user:logout:";

    private final ReactiveRedisOperations<String, String> redisTemplate;

    public TokenRevocationService(ReactiveRedisOperations<String, String> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    /**
     * Checks whether a token with the given JTI or issued prior to user logout timestamp is revoked.
     */
    public Mono<Boolean> isRevoked(String jti, String userId, Instant issuedAt) {
        if (jti == null && userId == null) {
            return Mono.just(false);
        }

        Mono<Boolean> jtiRevoked = jti != null
                ? redisTemplate.hasKey(JTI_BLACKLIST_PREFIX + jti)
                : Mono.just(false);

        Mono<Boolean> userRevoked = userId != null
                ? redisTemplate.opsForValue().get(USER_LOGOUT_PREFIX + userId)
                .map(logoutEpochStr -> {
                    try {
                        long logoutEpoch = Long.parseLong(logoutEpochStr);
                        return issuedAt != null && issuedAt.toEpochMilli() < logoutEpoch;
                    } catch (NumberFormatException e) {
                        return false;
                    }
                })
                .defaultIfEmpty(false)
                : Mono.just(false);

        return Mono.zip(jtiRevoked, userRevoked)
                .map(tuple -> {
                    boolean revoked = tuple.getT1() || tuple.getT2();
                    if (revoked) {
                        log.warn("Token revocation hit for JTI: {}, User: {}", jti, userId);
                    }
                    return revoked;
                })
                .onErrorResume(e -> {
                    log.error("Redis error checking token revocation, enforcing fail-closed for zero trust: {}", e.getMessage());
                    return Mono.just(true); // FAIL-CLOSED: Treat token as revoked when revocation status cannot be verified
                });
    }
}
