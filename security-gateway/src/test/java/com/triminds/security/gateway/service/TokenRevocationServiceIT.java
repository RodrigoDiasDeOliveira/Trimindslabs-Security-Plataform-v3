package com.triminds.security.gateway.service;

import com.triminds.security.shared.test.EnabledIfDocker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.ReactiveRedisOperations;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@SpringBootTest
@Testcontainers
@Tag("integration")
@EnabledIfDocker
class TokenRevocationServiceIT {

    @Container
    static GenericContainer<?> redis = new GenericContainer<>("redis:7-alpine")
            .withExposedPorts(6379);

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", () -> redis.getMappedPort(6379));
        // Disable real JWKS HTTP fetch for integration test
        registry.add("spring.security.oauth2.resourceserver.jwt.jwk-set-uri", () -> "http://localhost:8082/.well-known/jwks.json");
    }

    @Autowired
    private TokenRevocationService tokenRevocationService;

    @Autowired
    private ReactiveRedisOperations<String, String> redisOperations;

    @Test
    @DisplayName("Redis: Active unrevoked token passes revocation check")
    void testActiveTokenNotRevoked() {
        String jti = UUID.randomUUID().toString();
        String userId = UUID.randomUUID().toString();
        Instant issuedAt = Instant.now();

        StepVerifier.create(tokenRevocationService.isRevoked(jti, userId, issuedAt))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    @DisplayName("Redis: Revoked JTI blacklist entry rejects token")
    void testRevokedJtiBlacklisted() {
        String jti = UUID.randomUUID().toString();
        String userId = UUID.randomUUID().toString();
        Instant issuedAt = Instant.now();

        // Place token into Redis blacklist with 60s TTL
        redisOperations.opsForValue().set("token:blacklist:jti:" + jti, "1", Duration.ofSeconds(60)).block();

        StepVerifier.create(tokenRevocationService.isRevoked(jti, userId, issuedAt))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    @DisplayName("Redis: User global logout epoch invalidates previously issued tokens")
    void testUserLogoutEpochInvalidatesPriorTokens() {
        String userId = UUID.randomUUID().toString();
        String jti = UUID.randomUUID().toString();

        Instant tokenIssuedAt = Instant.now().minus(10, ChronoUnit.MINUTES);
        Instant logoutTime = Instant.now();

        // Register user logout epoch in Redis
        redisOperations.opsForValue().set("token:user:logout:" + userId, String.valueOf(logoutTime.toEpochMilli())).block();

        // Token issued BEFORE logout must be marked revoked
        StepVerifier.create(tokenRevocationService.isRevoked(jti, userId, tokenIssuedAt))
                .expectNext(true)
                .verifyComplete();

        // Token issued AFTER logout must NOT be revoked
        Instant newTokenIssuedAt = Instant.now().plus(1, ChronoUnit.MINUTES);
        StepVerifier.create(tokenRevocationService.isRevoked(UUID.randomUUID().toString(), userId, newTokenIssuedAt))
                .expectNext(false)
                .verifyComplete();
    }
}
