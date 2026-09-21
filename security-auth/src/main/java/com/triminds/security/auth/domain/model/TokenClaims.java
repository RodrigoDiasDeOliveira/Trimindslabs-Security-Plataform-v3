package com.triminds.security.auth.domain.model;

import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Validated claims for JWT minting.
 */
public record TokenClaims(
        UUID jti,
        String issuer,
        UserId subject,
        OrganizationId organizationId,
        TenantId tenantId,
        String email,
        Set<SecurityRole> roles,
        Instant issuedAt,
        Instant expiresAt,
        String mfaLevel // e.g. NONE, TOTP, WEBAUTHN
) {
    public static TokenClaims create(String issuer, UserId subject, OrganizationId organizationId, TenantId tenantId, String email, Set<SecurityRole> roles, long ttlSeconds, String mfaLevel) {
        Instant now = Instant.now();
        return new TokenClaims(
                UUID.randomUUID(),
                issuer,
                subject,
                organizationId,
                tenantId,
                email,
                roles,
                now,
                now.plusSeconds(ttlSeconds),
                mfaLevel
        );
    }
}
