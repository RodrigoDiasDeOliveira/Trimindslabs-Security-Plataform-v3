package com.triminds.security.auth.application.service;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.util.Base64URL;
import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.auth.domain.model.TokenClaims;
import com.triminds.security.auth.domain.port.in.AuthenticateUseCase;
import com.triminds.security.auth.domain.port.in.TokenRevocationUseCase;
import com.triminds.security.auth.domain.port.out.IdentityVerificationPort;
import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import com.triminds.security.auth.domain.port.out.RevocationStorePort;
import com.triminds.security.auth.domain.port.out.SigningPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * Core Authentication and JWT Minting Service.
 *
 * JWT signing is delegated to SigningPort so production implementations can use
 * a remote KMS/Vault Transit operation without exposing private key material.
 */
@Service
public class AuthenticationService implements AuthenticateUseCase, TokenRevocationUseCase {

    private static final Logger log = LoggerFactory.getLogger(AuthenticationService.class);

    private final KeyManagementPort keyManagementPort;
    private final SigningPort signingPort;
    private final IdentityVerificationPort identityVerificationPort;
    private final RevocationStorePort revocationStorePort;

    @Value("${triminds.auth.jwt.issuer:https://auth.triminds.internal}")
    private String issuer;

    @Value("${triminds.auth.jwt.access-token-ttl-seconds:900}")
    private long accessTokenTtlSeconds;

    @Autowired
    public AuthenticationService(KeyManagementPort keyManagementPort,
                                 SigningPort signingPort,
                                 IdentityVerificationPort identityVerificationPort,
                                 RevocationStorePort revocationStorePort) {
        this.keyManagementPort = keyManagementPort;
        this.signingPort = signingPort;
        this.identityVerificationPort = identityVerificationPort;
        this.revocationStorePort = revocationStorePort;
    }

    public AuthenticationService(KeyManagementPort keyManagementPort,
                                 IdentityVerificationPort identityVerificationPort,
                                 RevocationStorePort revocationStorePort) {
        this(keyManagementPort,
             (SigningPort) keyManagementPort,
             identityVerificationPort,
             revocationStorePort);
    }

    @Override
    public Result<AuthToken, String> authenticateWithPassword(TenantId tenantId, String username, String rawPassword, String mfaCode, String clientIp) {
        log.info("Authenticating user {} for tenant {} from IP {}", username, tenantId, clientIp);

        Result<IdentityVerificationPort.VerifiedIdentity, String> verifyRes = identityVerificationPort.verifyCredentials(tenantId, username, rawPassword);
        if (verifyRes.isFailure()) {
            return Result.failure(verifyRes.getError().orElse("Invalid credentials"));
        }

        IdentityVerificationPort.VerifiedIdentity identity = verifyRes.getValue().orElseThrow();

        // Identity is authoritative, but Auth must still enforce the tenant invariant
        // at its own trust boundary before minting a token.
        if (!tenantId.equals(identity.tenantId())) {
            return Result.failure("TENANT_BOUNDARY_VIOLATION");
        }

        String mfaLevel = "NONE";
        if (identity.mfaEnabled()) {
            if (mfaCode == null || mfaCode.isBlank() || !identityVerificationPort.verifyMfaCode(identity.id(), mfaCode)) {
                return Result.failure("MFA_REQUIRED: Valid TOTP/FIDO2 token is mandatory");
            }
            mfaLevel = "TOTP";
        }

        TokenClaims claims = TokenClaims.create(
                issuer,
                identity.id(),
                identity.organizationId(),
                identity.tenantId(),
                identity.email(),
                identity.roles(),
                accessTokenTtlSeconds,
                mfaLevel
        );

        return mintToken(claims);
    }

    @Override
    public Result<AuthToken, String> authenticateWithResolvedContext(
            String username, String rawPassword, String mfaCode, String clientIp) {

        log.info("Authenticating user {} with server-resolved security context from IP {}", username, clientIp);

        Result<IdentityVerificationPort.VerifiedIdentity, String> verifyRes =
                identityVerificationPort.verifyCredentials(username, rawPassword);
        if (verifyRes.isFailure()) {
            return Result.failure(verifyRes.getError().orElse("Invalid credentials"));
        }

        IdentityVerificationPort.VerifiedIdentity identity = verifyRes.getValue().orElseThrow();

        String mfaLevel = "NONE";
        if (identity.mfaEnabled()) {
            if (mfaCode == null || mfaCode.isBlank()
                    || !identityVerificationPort.verifyMfaCode(identity.id(), mfaCode)) {
                return Result.failure("MFA_REQUIRED: Valid TOTP/FIDO2 token is mandatory");
            }
            mfaLevel = "TOTP";
        }

        TokenClaims claims = TokenClaims.create(
                issuer,
                identity.id(),
                identity.organizationId(),
                identity.tenantId(),
                identity.email(),
                identity.roles(),
                accessTokenTtlSeconds,
                mfaLevel
        );

        return mintToken(claims);
    }

    @Override
    public Result<AuthToken, String> refreshAccessToken(String refreshToken, String clientIp) {
        return Result.failure("Refresh token flow requires active secure session context");
    }

    @Override
    public Result<Void, String> revokeTokenByJti(UUID jti, long remainingTtlSeconds) {
        revocationStorePort.blacklistJti(jti, remainingTtlSeconds);
        log.info("Revoked JTI {} for {} seconds", jti, remainingTtlSeconds);
        return Result.success();
    }

    @Override
    public Result<Void, String> revokeAllUserSessions(UserId userId) {
        revocationStorePort.registerUserGlobalRevocation(userId);
        log.info("Revoked all active sessions for User {}", userId);
        return Result.success();
    }

    private Result<AuthToken, String> mintToken(TokenClaims claims) {
        try {
            String activeKeyId = signingPort.getActiveKeyId();
            if (!activeKeyId.equals(keyManagementPort.getActiveKeyId())) {
                throw new IllegalStateException("Signing and verification key IDs are out of sync");
            }

            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(activeKeyId)
                    .type(JOSEObjectType.JWT)
                    .build();

            List<String> roleStrings = claims.roles().stream()
                    .map(r -> r.getAuthority())
                    .toList();

            com.nimbusds.jwt.JWTClaimsSet claimsSet = new com.nimbusds.jwt.JWTClaimsSet.Builder()
                    .jwtID(claims.jti().toString())
                    .issuer(claims.issuer())
                    .subject(claims.subject().toString())
                    .issueTime(Date.from(claims.issuedAt()))
                    .expirationTime(Date.from(claims.expiresAt()))
                    .claim("organization_id", claims.organizationId().toString())
                    .claim("tenant_id", claims.tenantId() == null ? null : claims.tenantId().toString())
                    .claim("email", claims.email())
                    .claim("roles", roleStrings)
                    .claim("mfa_level", claims.mfaLevel())
                    .build();

            String encodedHeader = header.toBase64URL().toString();
            String encodedPayload = Base64URL.encode(claimsSet.toString()).toString();
            String signingInput = encodedHeader + "." + encodedPayload;
            String encodedSignature = Base64URL.encode(signingPort.sign(signingInput)).toString();
            String serializedToken = signingInput + "." + encodedSignature;
            String refreshToken = UUID.randomUUID().toString();

            AuthToken authToken = AuthToken.of(
                    serializedToken,
                    accessTokenTtlSeconds,
                    refreshToken,
                    activeKeyId,
                    claims.jti()
            );

            return Result.success(authToken);
        } catch (Exception e) {
            log.error("Failed to mint asymmetric RS256 token", e);
            return Result.failure("CRYPTOGRAPHIC_TOKEN_GENERATION_FAILED");
        }
    }
}
