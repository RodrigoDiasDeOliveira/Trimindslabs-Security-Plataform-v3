package com.triminds.security.gateway.config;

import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.security.Principal;
import java.util.List;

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
                        .pathMatchers("/.well-known/**", "/auth/login", "/auth/token", "/auth/register", "/actuator/health/**").permitAll()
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
    public KeyResolver robustKeyResolver() {
        return exchange -> exchange.getPrincipal()
                .map(Principal::getName)
                .map(principalName -> "user:" + principalName)
                .switchIfEmpty(Mono.defer(() -> {
                    String clientIp = resolveRealClientIp(exchange);
                    return Mono.just("ip:" + clientIp);
                }));
    }

    public static String resolveRealClientIp(ServerWebExchange exchange) {
        // Safe check for X-Forwarded-For header if behind trusted reverse proxy
        List<String> xff = exchange.getRequest().getHeaders().get("X-Forwarded-For");
        if (xff != null && !xff.isEmpty()) {
            String clientIp = xff.get(0).split(",")[0].trim();
            if (!clientIp.isEmpty() && !"unknown".equalsIgnoreCase(clientIp)) {
                return clientIp;
            }
        }
        InetSocketAddress remoteAddress = exchange.getRequest().getRemoteAddress();
        if (remoteAddress != null && remoteAddress.getAddress() != null) {
            return remoteAddress.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}
