package com.triminds.security.gateway.filter;

import com.triminds.security.gateway.service.TokenRevocationService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class AccessControlGlobalFilterTest {

    @Test
    @DisplayName("Filter strips untrusted spoofed client headers and attaches verified claims from JWT")
    void testSanitizesUntrustedHeadersAndAttachesVerifiedClaims() {
        TokenRevocationService revocationService = new TokenRevocationService(null) {
            @Override
            public Mono<Boolean> isRevoked(String jti, String userId, Instant issuedAt) {
                return Mono.just(false); // Active, valid token
            }
        };

        AccessControlGlobalFilter filter = new AccessControlGlobalFilter(revocationService);

        // Client attempts to spoof X-Tenant-ID and X-Roles headers
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/resource")
                .header("X-Tenant-ID", "malicious-spoofed-tenant")
                .header("X-Roles", "ROLE_PLATFORM_ADMIN")
                .header("X-User-ID", "attacker")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        // Legitimate JWT issued for tenant-123 and user-456 with ROLE_STANDARD_USER
        Jwt jwt = Jwt.withTokenValue("mock-valid-token")
                .header("alg", "RS256")
                .jti("jti-789")
                .subject("user-456")
                .claim("tenant_id", "tenant-123")
                .claim("roles", List.of("ROLE_STANDARD_USER"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        JwtAuthenticationToken auth = new JwtAuthenticationToken(jwt);

        AtomicReference<ServerWebExchange> filteredExchange = new AtomicReference<>();
        GatewayFilterChain chain = mutatedExchange -> {
            filteredExchange.set(mutatedExchange);
            return Mono.empty();
        };

        StepVerifier.create(
                filter.filter(exchange, chain)
                        .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(Mono.just(new SecurityContextImpl(auth))))
        ).verifyComplete();

        assertThat(filteredExchange.get()).isNotNull();
        HttpHeaders outgoingHeaders = filteredExchange.get().getRequest().getHeaders();

        // Verify spoofed headers were eliminated and replaced with genuine verified claims
        assertThat(outgoingHeaders.getFirst("X-Tenant-ID")).isEqualTo("tenant-123");
        assertThat(outgoingHeaders.getFirst("X-User-ID")).isEqualTo("user-456");
        assertThat(outgoingHeaders.getFirst("X-Roles")).isEqualTo("ROLE_STANDARD_USER");
        assertThat(outgoingHeaders.getFirst("X-Correlation-ID")).isNotNull();
    }

    @Test
    @DisplayName("Revoked token is rejected with HTTP 401 Unauthorized")
    void testRevokedTokenRejected() {
        TokenRevocationService revocationService = new TokenRevocationService(null) {
            @Override
            public Mono<Boolean> isRevoked(String jti, String userId, Instant issuedAt) {
                return Mono.just(true); // Revoked token!
            }
        };

        AccessControlGlobalFilter filter = new AccessControlGlobalFilter(revocationService);
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/resource").build();
        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        Jwt jwt = Jwt.withTokenValue("mock-revoked-token")
                .header("alg", "RS256")
                .jti("revoked-jti")
                .subject("user-456")
                .claim("tenant_id", "tenant-123")
                .claim("roles", List.of("ROLE_STANDARD_USER"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        JwtAuthenticationToken auth = new JwtAuthenticationToken(jwt);

        GatewayFilterChain chain = mutatedExchange -> Mono.empty();

        StepVerifier.create(
                filter.filter(exchange, chain)
                        .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(Mono.just(new SecurityContextImpl(auth))))
        ).verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }
}
