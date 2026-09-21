package com.triminds.security.identity.domain.model;

import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.UUID;

/**
 * MFA Factor entity representing TOTP or WebAuthn credentials.
 */
public class MfaFactor {
    private final UUID id;
    private final UserId identityId;
    private final String factorType; // TOTP, WEBAUTHN
    private final String secretEncrypted;
    private String status;
    private Instant lastUsedAt;
    private final Instant createdAt;

    public MfaFactor(UUID id, UserId identityId, String factorType, String secretEncrypted, String status, Instant lastUsedAt, Instant createdAt) {
        this.id = id;
        this.identityId = identityId;
        this.factorType = factorType;
        this.secretEncrypted = secretEncrypted;
        this.status = status;
        this.lastUsedAt = lastUsedAt;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    public static MfaFactor createTotp(UserId identityId, String secretEncrypted) {
        return new MfaFactor(UUID.randomUUID(), identityId, "TOTP", secretEncrypted, "ACTIVE", null, Instant.now());
    }

    public UUID getId() { return id; }
    public UserId getIdentityId() { return identityId; }
    public String getFactorType() { return factorType; }
    public String getSecretEncrypted() { return secretEncrypted; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
