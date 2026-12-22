package com.triminds.security.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.triminds.security.auth.application.service.AuthenticationService;
import com.triminds.security.auth.application.service.JwksRotationService;
import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.auth.domain.port.out.IdentityVerificationPort;
import com.triminds.security.auth.domain.port.out.RevocationStorePort;
import com.triminds.security.auth.infrastructure.adapter.out.kms.VaultKmsAdapter;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.security.interfaces.RSAPublicKey;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;

class AuthenticationServiceTest {

    private VaultKmsAdapter kmsAdapter;
    private FakeIdentityVerificationPort identityVerificationPort;
    private FakeRevocationStorePort revocationStorePort;
    private AuthenticationService authService;

    @BeforeEach
    void setUp() {
        kmsAdapter = new VaultKmsAdapter("key-test-2026");
        identityVerificationPort = new FakeIdentityVerificationPort();
        revocationStorePort = new FakeRevocationStorePort();
        authService = new AuthenticationService(kmsAdapter, identityVerificationPort, revocationStorePort);
        ReflectionTestUtils.setField(authService, "issuer", "https://auth.triminds.internal");
        ReflectionTestUtils.setField(authService, "accessTokenTtlSeconds", 900L);
    }

    @Test
    @DisplayName("Authenticates valid credentials without MFA and mints verifiable RS256 token")
    void testSuccessfulAuthenticationWithoutMfa() throws Exception {
        TenantId tenantId = TenantId.random();
        OrganizationId organizationId = OrganizationId.random();
        UserId userId = UserId.random();

        identityVerificationPort.registerUser(tenantId, "alice", "Secret123!",
                new IdentityVerificationPort.VerifiedIdentity(userId, organizationId, tenantId, "alice@triminds.com", Set.of(SecurityRole.STANDARD_USER), false));

        Result<AuthToken, String> result = authService.authenticateWithPassword(
                tenantId, "alice", "Secret123!", null, "192.168.1.50"
        );

        assertThat(result.isSuccess()).isTrue();
        AuthToken token = result.getValue().get();
        assertThat(token.accessToken()).isNotBlank();
        assertThat(token.tokenType()).isEqualTo("Bearer");
        assertThat(token.expiresInSeconds()).isEqualTo(900L);
        assertThat(token.keyId()).isEqualTo("key-test-2026");
        assertThat(token.refreshToken()).isNull();
        assertThat(new ObjectMapper().findAndRegisterModules().writeValueAsString(token))
                .doesNotContain("refreshToken");

        // Cryptographically verify token signature with public key from KMS
        SignedJWT signedJWT = SignedJWT.parse(token.accessToken());
        RSAPublicKey publicKey = (RSAPublicKey) kmsAdapter.getPublicKey(token.keyId());
        assertThat(publicKey).isNotNull();
        boolean verified = signedJWT.verify(new RSASSAVerifier(publicKey));
        assertThat(verified).isTrue();

        // Verify claims
        assertThat(signedJWT.getJWTClaimsSet().getIssuer()).isEqualTo("https://auth.triminds.internal");
        assertThat(signedJWT.getJWTClaimsSet().getSubject()).isEqualTo(userId.toString());
        assertThat(signedJWT.getJWTClaimsSet().getStringClaim("tenant_id")).isEqualTo(tenantId.toString());
        assertThat(signedJWT.getJWTClaimsSet().getStringListClaim("roles")).contains("ROLE_STANDARD_USER");
        assertThat(signedJWT.getJWTClaimsSet().getStringClaim("mfa_level")).isEqualTo("NONE");
    }

    @Test
    @DisplayName("Enforces MFA challenge when user has MFA enabled")
    void testMfaEnforcement() {
        TenantId tenantId = TenantId.random();
        OrganizationId organizationId = OrganizationId.random();
        UserId userId = UserId.random();

        identityVerificationPort.registerUser(tenantId, "bob", "Secret123!",
                new IdentityVerificationPort.VerifiedIdentity(userId, organizationId, tenantId, "bob@triminds.com", Set.of(SecurityRole.TENANT_ADMIN), true));
        identityVerificationPort.setValidMfaCode(userId, "123456");

        // 1. Missing MFA code -> Rejection
        Result<AuthToken, String> resMissing = authService.authenticateWithPassword(tenantId, "bob", "Secret123!", null, "10.0.0.1");
        assertThat(resMissing.isFailure()).isTrue();
        assertThat(resMissing.getError().get()).contains("MFA_REQUIRED");

        // 2. Invalid MFA code -> Rejection
        Result<AuthToken, String> resInvalid = authService.authenticateWithPassword(tenantId, "bob", "Secret123!", "000000", "10.0.0.1");
        assertThat(resInvalid.isFailure()).isTrue();
        assertThat(resInvalid.getError().get()).contains("MFA_REQUIRED");

        // 3. Valid MFA code -> Success with mfa_level = "TOTP"
        Result<AuthToken, String> resValid = authService.authenticateWithPassword(tenantId, "bob", "Secret123!", "123456", "10.0.0.1");
        assertThat(resValid.isSuccess()).isTrue();
    }

    @Test
    @DisplayName("Token revocation properly blacklists JTI and records global user epoch")
    void testTokenRevocation() {
        UUID jti = UUID.randomUUID();
        UserId userId = UserId.random();

        authService.revokeTokenByJti(jti, 600L);
        assertThat(revocationStorePort.isJtiBlacklisted(jti)).isTrue();

        authService.revokeAllUserSessions(userId);
        assertThat(revocationStorePort.hasGlobalRevocation(userId)).isTrue();
    }

    @Test
    @DisplayName("JWKS Key Rotation generates new active key ID and exposes public JWKS")
    void testJwksKeyRotation() {
        JwksRotationService rotationService = new JwksRotationService(kmsAdapter);
        String initialKeyId = kmsAdapter.getActiveKeyId();

        rotationService.triggerManualRotation("Emergency security audit rollover");

        String newKeyId = kmsAdapter.getActiveKeyId();
        assertThat(newKeyId).isNotEqualTo(initialKeyId);
        assertThat(kmsAdapter.getPublicKey(newKeyId)).isNotNull();
        assertThat(kmsAdapter.getPublicKey(initialKeyId)).isNotNull(); // Old key preserved for grace period

        String jwksJson = kmsAdapter.getJwksJson();
        assertThat(jwksJson).contains(newKeyId);
        assertThat(jwksJson).contains(initialKeyId);
    }

    // --- In-Memory Fakes ---

    private static class FakeIdentityVerificationPort implements IdentityVerificationPort {
        private final Map<String, VerifiedIdentity> userCredentials = new ConcurrentHashMap<>();
        private final Map<UserId, String> validMfaCodes = new ConcurrentHashMap<>();

        public void registerUser(TenantId tenantId, String username, String password, VerifiedIdentity identity) {
            userCredentials.put(tenantId + ":" + username + ":" + password, identity);
        }

        public void setValidMfaCode(UserId userId, String code) {
            validMfaCodes.put(userId, code);
        }

        @Override
        public Result<VerifiedIdentity, String> verifyCredentials(String username, String rawPassword) {
            return Result.failure("Invalid credentials");
        }

        @Override
        public Result<VerifiedIdentity, String> verifyCredentials(TenantId tenantId, String username, String rawPassword) {
            VerifiedIdentity id = userCredentials.get(tenantId + ":" + username + ":" + rawPassword);
            if (id != null) return Result.success(id);
            return Result.failure("Invalid credentials");
        }

        @Override
        public boolean verifyMfaCode(UserId userId, String mfaCode) {
            return Objects.equals(validMfaCodes.get(userId), mfaCode);
        }
    }

    private static class FakeRevocationStorePort implements RevocationStorePort {
        private final Set<UUID> blacklistedJtis = ConcurrentHashMap.newKeySet();
        private final Set<UserId> globalRevocations = ConcurrentHashMap.newKeySet();

        @Override
        public void blacklistJti(UUID jti, long ttlSeconds) {
            blacklistedJtis.add(jti);
        }

        @Override
        public void registerUserGlobalRevocation(UserId userId) {
            globalRevocations.add(userId);
        }

        @Override
        public boolean isJtiBlacklisted(UUID jti) {
            return blacklistedJtis.contains(jti);
        }

        public boolean hasGlobalRevocation(UserId userId) {
            return globalRevocations.contains(userId);
        }
    }
}
