package com.triminds.security.gateway.config;

import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.security.Principal;

/**
 * Reactive Security & Gateway Key Resolver Configuration.
 * Addresses SEC-008 (CWE-770) by providing multi-tiered KeyResolver fallback to client IP.
 */
@Configuration
@EnableWebFluxSecurity
public class GatewaySecurityConfig {

    @Bean
    public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(ServerHttpSecurity.CorsSpec::disable)
                .authorizeExchange(exchanges -> exchanges
                        // Public discovery, auth and health endpoints
                        .pathMatchers(
                                "/.well-known/**",
                                "/auth/login",
                                "/api/v1/identity/registration",
                                "/api/v1/bootstrap",
                                "/actuator/health/**").permitAll()
                        .pathMatchers(HttpMethod.OPTIONS).permitAll()
                        // All internal API routes require valid authenticated Bearer JWT
                        .anyExchange().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> {}))
                .build();
    }

    /**
     * Hierarchical Rate Limiting KeyResolver:
     * 1. Authenticated User: `user:{userId}`
     * 2. Anonymous / Pre-Auth requests: `ip:{clientIp}` (mitigates global bucket exhaustion)
     */
    @Bean
     @Primary
    public KeyResolver robustKeyResolver() {
        return exchange -> exchange.getPrincipal()
                .map(Principal::getName)
                .map(principalName -> "user:" + principalName)
                .switchIfEmpty(Mono.defer(() -> {
                    String clientIp = resolveRealClientIp(exchange);
                    return Mono.just("ip:" + clientIp);
                }));
    }

    @Bean
    public KeyResolver anonymousIpKeyResolver() {
        return exchange -> Mono.just("ip:" + resolveRealClientIp(exchange));
    }

    public static String resolveRealClientIp(ServerWebExchange exchange) {
        // Forwarding headers are client-controlled unless a trusted proxy is configured.
        InetSocketAddress remoteAddress = exchange.getRequest().getRemoteAddress();
        if (remoteAddress != null && remoteAddress.getAddress() != null) {
            return remoteAddress.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}
