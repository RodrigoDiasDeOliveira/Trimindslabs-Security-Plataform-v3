package com.triminds.security.gateway.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.ReactiveRedisOperations;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.lang.reflect.Proxy;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class TokenRevocationServiceTest {

    @Test
    @DisplayName("Token with blacklisted JTI is evaluated as revoked (true)")
    void testRevokedJtiReturnsTrue() {
        ReactiveRedisOperations<String, String> redisTemplate = createFakeRedisTemplate(true, null);
        TokenRevocationService service = new TokenRevocationService(redisTemplate);

        StepVerifier.create(service.isRevoked("revoked-jti-123", "user-456", Instant.now()))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    @DisplayName("Token issued prior to user epoch revocation is evaluated as revoked (true)")
    void testUserEpochRevocationReturnsTrue() {
        // Token issued 100 seconds ago, user logged out 50 seconds ago
        Instant tokenIssuedAt = Instant.now().minusSeconds(100);
        long logoutEpoch = Instant.now().minusSeconds(50).toEpochMilli();

        ReactiveRedisOperations<String, String> redisTemplate = createFakeRedisTemplate(false, String.valueOf(logoutEpoch));
        TokenRevocationService service = new TokenRevocationService(redisTemplate);

        StepVerifier.create(service.isRevoked("valid-jti-123", "user-456", tokenIssuedAt))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    @DisplayName("Valid active token without blacklisted JTI or epoch passes (false)")
    void testActiveTokenReturnsFalse() {
        Instant tokenIssuedAt = Instant.now();
        long olderLogoutEpoch = Instant.now().minusSeconds(3600).toEpochMilli();

        ReactiveRedisOperations<String, String> redisTemplate = createFakeRedisTemplate(false, String.valueOf(olderLogoutEpoch));
        TokenRevocationService service = new TokenRevocationService(redisTemplate);

        StepVerifier.create(service.isRevoked("valid-jti-999", "user-456", tokenIssuedAt))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    @DisplayName("Redis connection failure enforces Zero Trust FAIL-CLOSED (returns true)")
    void testRedisOutageFailsClosed() {
        ReactiveRedisOperations<String, String> failingTemplate = createFailingRedisTemplate();
        TokenRevocationService service = new TokenRevocationService(failingTemplate);

        StepVerifier.create(service.isRevoked("any-jti", "any-user", Instant.now()))
                .expectNext(true) // Zero Trust: Revoked status is enforced on failure
                .verifyComplete();
    }

    // --- Dynamic Proxy Fake for Reactive Redis without Mockito agent ---

    @SuppressWarnings("unchecked")
    private ReactiveRedisOperations<String, String> createFakeRedisTemplate(boolean hasJti, String epochValue) {
        ReactiveValueOperations<String, String> ops = (ReactiveValueOperations<String, String>) Proxy.newProxyInstance(
                ReactiveValueOperations.class.getClassLoader(),
                new Class<?>[]{ReactiveValueOperations.class},
                (proxy, method, args) -> {
                    if ("get".equals(method.getName())) {
                        return epochValue != null ? Mono.just(epochValue) : Mono.empty();
                    }
                    return Mono.empty();
                }
        );

        return (ReactiveRedisOperations<String, String>) Proxy.newProxyInstance(
                ReactiveRedisOperations.class.getClassLoader(),
                new Class<?>[]{ReactiveRedisOperations.class},
                (proxy, method, args) -> {
                    if ("hasKey".equals(method.getName())) {
                        return Mono.just(hasJti);
                    }
                    if ("opsForValue".equals(method.getName())) {
                        return ops;
                    }
                    return Mono.empty();
                }
        );
    }

    @SuppressWarnings("unchecked")
    private ReactiveRedisOperations<String, String> createFailingRedisTemplate() {
        ReactiveValueOperations<String, String> failingOps = (ReactiveValueOperations<String, String>) Proxy.newProxyInstance(
                ReactiveValueOperations.class.getClassLoader(),
                new Class<?>[]{ReactiveValueOperations.class},
                (proxy, method, args) -> Mono.error(new RuntimeException("Redis cluster connection refused"))
        );

        return (ReactiveRedisOperations<String, String>) Proxy.newProxyInstance(
                ReactiveRedisOperations.class.getClassLoader(),
                new Class<?>[]{ReactiveRedisOperations.class},
                (proxy, method, args) -> {
                    if ("opsForValue".equals(method.getName())) {
                        return failingOps;
                    }
                    return Mono.error(new RuntimeException("Redis cluster connection refused"));
                }
        );
    }
}
