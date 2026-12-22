package com.triminds.security.auth.domain.model;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.UUID;

/**
 * Minted OAuth2/OIDC Token set.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AuthToken(
        String accessToken,
        String tokenType,
        long expiresInSeconds,
        String refreshToken,
        String keyId,
        UUID jti,
        Instant issuedAt
) {
    public static AuthToken of(String accessToken, long ttl, String refreshToken, String kid, UUID jti) {
        return new AuthToken(accessToken, "Bearer", ttl, refreshToken, kid, jti, Instant.now());
    }
}
