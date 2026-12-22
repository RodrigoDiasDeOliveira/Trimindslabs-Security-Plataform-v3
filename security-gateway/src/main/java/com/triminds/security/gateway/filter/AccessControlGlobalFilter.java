package com.triminds.security.gateway.filter;

import com.triminds.security.gateway.service.TokenRevocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Global Zero Trust Security Filter for Spring Cloud Gateway.
 * - Extracts validated JWT claims
 * - Performs real-time Redis blacklist check (SEC-005)
 * - Injects sanitized X-Tenant-ID, X-User-ID, X-Roles, and correlation headers into downstream services
 */
@Component
public class AccessControlGlobalFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(AccessControlGlobalFilter.class);

    private final TokenRevocationService tokenRevocationService;

    public AccessControlGlobalFilter(TokenRevocationService tokenRevocationService) {
        this.tokenRevocationService = tokenRevocationService;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        String correlationId = exchange.getRequest().getHeaders().getFirst("X-Correlation-ID");
        if (correlationId == null || correlationId.isBlank()) {
            correlationId = UUID.randomUUID().toString();
        }

        final String finalCorrelationId = correlationId;

        // Sanitization: Strip untrusted inbound security headers from client to eliminate spoofing
        ServerHttpRequest.Builder sanitizedBuilder = exchange.getRequest().mutate();
        sanitizedBuilder.headers(headers -> {
            headers.remove("X-Tenant-ID");
            headers.remove("X-User-ID");
            headers.remove("X-Roles");
            headers.remove("X-User-Epoch");
            headers.remove("X-Client-IP");
        });

        // Bypass security header decoration for public endpoints
        if (path.equals("/.well-known")
                || path.startsWith("/.well-known/")
                || path.equals("/auth/login")
                || path.equals("/api/v1/identity/registration")
                || path.equals("/api/v1/bootstrap")
                || path.equals("/actuator/health")
                || path.startsWith("/actuator/health/")) {
            ServerHttpRequest mutatedRequest = sanitizedBuilder
                    .header("X-Correlation-ID", finalCorrelationId)
                    .build();
            return chain.filter(exchange.mutate().request(mutatedRequest).build());
        }

        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(auth -> auth instanceof JwtAuthenticationToken)
                .cast(JwtAuthenticationToken.class)
                .flatMap(jwtAuth -> {
                    Jwt jwt = jwtAuth.getToken();
                    String jti = jwt.getId();
                    String userId = jwt.getSubject();
                    Instant issuedAt = jwt.getIssuedAt();
                    String tenantId = jwt.getClaimAsString("tenant_id");
                    List<String> roles = jwt.getClaimAsStringList("roles");

                    if (tenantId == null || tenantId.isBlank()) {
                        log.warn("Blocked request with JWT missing tenant_id claim. Path: {}", path);
                        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                        return exchange.getResponse().setComplete();
                    }

                    // 1. Evaluate Redis Revocation Blacklist
                    return tokenRevocationService.isRevoked(jti, userId, issuedAt)
                            .flatMap(isRevoked -> {
                                if (isRevoked) {
                                    log.warn("Rejected revoked token JTI: {} for user: {}", jti, userId);
                                    exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                                    return exchange.getResponse().setComplete();
                                }

                                // 2. Mutate downstream request with verified security headers
                                String rolesHeader = roles != null ? String.join(",", roles) : "ROLE_STANDARD_USER";
                                ServerHttpRequest mutatedRequest = sanitizedBuilder
                                        .header("X-Tenant-ID", tenantId)
                                        .header("X-User-ID", userId)
                                        .header("X-Roles", rolesHeader)
                                        .header("X-Correlation-ID", finalCorrelationId)
                                        .header("X-Client-IP", exchange.getRequest().getRemoteAddress() != null 
                                                ? exchange.getRequest().getRemoteAddress().getAddress().getHostAddress() 
                                                : "127.0.0.1")
                                        .build();

                                return chain.filter(exchange.mutate().request(mutatedRequest).build());
                            });
                })
                .switchIfEmpty(Mono.defer(() -> {
                    ServerHttpRequest unauthRequest = sanitizedBuilder
                            .header("X-Correlation-ID", finalCorrelationId)
                            .build();
                    return chain.filter(exchange.mutate().request(unauthRequest).build());
                }));
    }

    @Override
    public int getOrder() {
        return -100; // Execute right after authentication filter
    }
}
