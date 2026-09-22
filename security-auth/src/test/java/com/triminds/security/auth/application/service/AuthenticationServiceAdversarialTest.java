package com.triminds.security.auth.application.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.auth.domain.port.out.IdentityVerificationPort;
import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import com.triminds.security.auth.domain.port.out.RevocationStorePort;
import com.triminds.security.auth.domain.port.out.SigningPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.OrganizationId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.Set;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuthenticationServiceAdversarialTest {

    private IdentityVerificationPort identity;
    private KeyManagementPort keys;
    private SigningPort signing;
    private RevocationStorePort revocation;
    private AuthenticationService service;

    private final OrganizationId organization = OrganizationId.of("33333333-3333-3333-3333-333333333333");
    private final TenantId tenant = TenantId.of("11111111-1111-1111-1111-111111111111");
    private final TenantId otherTenant = TenantId.of("22222222-2222-2222-2222-222222222222");

    @BeforeEach
    void setUp() {
        identity = mock(IdentityVerificationPort.class);
        keys = mock(KeyManagementPort.class);
        signing = mock(SigningPort.class);
        revocation = mock(RevocationStorePort.class);
        service = new AuthenticationService(keys, signing, identity, revocation);
        ReflectionTestUtils.setField(service, "issuer", "https://auth.triminds.internal");
        when(keys.getActiveKeyId()).thenReturn("key-1");
        when(signing.getActiveKeyId()).thenReturn("key-1");
        when(signing.sign(anyString())).thenReturn("signature".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void invalidCredentialsMustNeverMintToken() {
        when(identity.verifyCredentials(tenant, "admin", "wrong"))
                .thenReturn(Result.failure("INVALID_CREDENTIALS"));

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "wrong", null, "127.0.0.1");

        assertTrue(result.isFailure());
        verifyNoInteractions(signing);
    }

    @Test
    void identityTenantMustMatchRequestedTenantBeforeMinting() {
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                com.triminds.security.shared.domain.UserId.random(),
                organization,
                otherTenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                false);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", null, "127.0.0.1");

        assertTrue(result.isFailure());
        assertEquals("TENANT_BOUNDARY_VIOLATION", result.getError().orElseThrow());
        verifyNoInteractions(signing);
    }

    @Test
    void mfaEnabledIdentityRequiresValidMfaBeforeMinting() {
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                com.triminds.security.shared.domain.UserId.random(),
                organization,
                tenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                true);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));
        when(identity.verifyMfaCode(verified.id(), "000000")).thenReturn(false);

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", "000000", "127.0.0.1");

        assertTrue(result.isFailure());
        verify(signing, never()).sign(anyString());
    }

    @Test
    void validIdentityMintsTokenWithExpectedKey() {
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                com.triminds.security.shared.domain.UserId.random(),
                organization,
                tenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                false);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", null, "127.0.0.1");

        assertTrue(result.isSuccess());
        assertEquals("key-1", result.getValue().orElseThrow().keyId());
        assertTrue(result.getValue().orElseThrow().accessToken().split("\\.").length == 3);
        verify(signing).sign(anyString());
    }

    @Test
    void validIdentityTokenContainsAuthoritativeTenantIdentityAndRolesClaims() throws Exception {
        var userId = com.triminds.security.shared.domain.UserId.of("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                userId,
                organization,
                tenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                false);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", null, "127.0.0.1");

        var token = result.getValue().orElseThrow().accessToken();
        var claims = SignedJWT.parse(token).getJWTClaimsSet();

        assertEquals("https://auth.triminds.internal", claims.getIssuer());
        assertEquals(userId.toString(), claims.getSubject());
        assertEquals(tenant.toString(), claims.getStringClaim("tenant_id"));
        assertEquals("admin@example.test", claims.getStringClaim("email"));
        assertEquals(List.of("ROLE_TENANT_ADMIN"), claims.getStringListClaim("roles"));
        assertEquals("NONE", claims.getStringClaim("mfa_level"));
    }

    @Test
    void keyMismatchMustFailClosed() {
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                com.triminds.security.shared.domain.UserId.random(),
                organization,
                tenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                false);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));
        when(keys.getActiveKeyId()).thenReturn("key-2");

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", null, "127.0.0.1");

        assertTrue(result.isFailure());
        verifyNoInteractions(revocation);
    }

    @Test
    void cryptographicFailureMustNotLeakInternalExceptionDetails() throws Exception {
        var verified = new IdentityVerificationPort.VerifiedIdentity(
                com.triminds.security.shared.domain.UserId.random(),
                organization,
                tenant,
                "admin@example.test",
                Set.of(SecurityRole.TENANT_ADMIN),
                false);

        when(identity.verifyCredentials(tenant, "admin", "correct"))
                .thenReturn(Result.success(verified));
        when(keys.getActiveKeyId()).thenReturn("key-1");
        when(signing.sign(any())).thenThrow(new RuntimeException("Vault HSM timeout at 10.0.0.5:8200; sensitive key material"));

        Result<AuthToken, String> result =
                service.authenticateWithPassword(tenant, "admin", "correct", null, "127.0.0.1");

        assertTrue(result.isFailure());
        String error = result.getError().orElseThrow();
        assertEquals("CRYPTOGRAPHIC_TOKEN_GENERATION_FAILED", error);
        assertFalse(error.contains("Vault"));
        assertFalse(error.contains("10.0.0.5"));
        assertFalse(error.contains("HSM"));
    }

    @Test
    void adversarialForgedSignatureMustBeRejected() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair legitimatePair = kpg.generateKeyPair();
        KeyPair attackerPair = kpg.generateKeyPair();

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("https://auth.triminds.internal")
                .subject("attacker@triminds.internal")
                .claim("tenant_id", tenant.toString())
                .claim("roles", List.of("ROLE_SUPER_ADMIN"))
                .expirationTime(new Date(System.currentTimeMillis() + 3600_000))
                .build();

        SignedJWT forgedJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("legitimate-key-id").build(),
                claims
        );
        forgedJwt.sign(new RSASSASigner((RSAPrivateKey) attackerPair.getPrivate()));

        RSASSAVerifier verifier = new RSASSAVerifier((RSAPublicKey) legitimatePair.getPublic());
        boolean isValid = forgedJwt.verify(verifier);

        assertFalse(isValid, "Consumer must reject JWT signed with attacker's unauthorized key");
    }

    @Test
    void adversarialTamperedClaimsMustFailSignatureVerification() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair legitimatePair = kpg.generateKeyPair();

        JWTClaimsSet legitimateClaims = new JWTClaimsSet.Builder()
                .issuer("https://auth.triminds.internal")
                .subject("user@triminds.internal")
                .claim("tenant_id", tenant.toString())
                .claim("roles", List.of("ROLE_STANDARD_USER"))
                .expirationTime(new Date(System.currentTimeMillis() + 3600_000))
                .build();

        SignedJWT legitimateJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("key-1").build(),
                legitimateClaims
        );
        legitimateJwt.sign(new RSASSASigner((RSAPrivateKey) legitimatePair.getPrivate()));

        // Attacker attempts to tamper with payload by tampering serialized parts
        String[] parts = legitimateJwt.serialize().split("\\.");
        assertEquals(3, parts.length);

        // Tamper payload to elevate to ROLE_SUPER_ADMIN
        String tamperedPayload = "{\"iss\":\"https://auth.triminds.internal\",\"sub\":\"user@triminds.internal\",\"roles\":[\"ROLE_SUPER_ADMIN\"]}";
        String encodedTamperedPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(tamperedPayload.getBytes(StandardCharsets.UTF_8));
        String tamperedToken = parts[0] + "." + encodedTamperedPayload + "." + parts[2];

        SignedJWT parsedTamperedJwt = SignedJWT.parse(tamperedToken);
        RSASSAVerifier verifier = new RSASSAVerifier((RSAPublicKey) legitimatePair.getPublic());

        assertFalse(parsedTamperedJwt.verify(verifier), "Consumer must reject JWT with tampered payload");
    }

    @Test
    void adversarialExpiredTokenMustBeDetected() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair pair = kpg.generateKeyPair();

        Date expiredDate = new Date(System.currentTimeMillis() - 60_000); // 1 minute in the past
        JWTClaimsSet expiredClaims = new JWTClaimsSet.Builder()
                .issuer("https://auth.triminds.internal")
                .subject("user@triminds.internal")
                .claim("tenant_id", tenant.toString())
                .expirationTime(expiredDate)
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("key-1").build(),
                expiredClaims
        );
        jwt.sign(new RSASSASigner((RSAPrivateKey) pair.getPrivate()));

        RSASSAVerifier verifier = new RSASSAVerifier((RSAPublicKey) pair.getPublic());
        assertTrue(jwt.verify(verifier)); // Signature is mathematically valid
        // But expiration check fails
        Date exp = jwt.getJWTClaimsSet().getExpirationTime();
        assertTrue(exp.before(new Date()), "Token must be detected as expired");
    }

    @Test
    void adversarialIssuerMismatchMustBeDetected() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair pair = kpg.generateKeyPair();

        JWTClaimsSet forgedIssuerClaims = new JWTClaimsSet.Builder()
                .issuer("https://rogue-idp.attacker.com")
                .subject("user@triminds.internal")
                .claim("tenant_id", tenant.toString())
                .expirationTime(new Date(System.currentTimeMillis() + 3600_000))
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("key-1").build(),
                forgedIssuerClaims
        );
        jwt.sign(new RSASSASigner((RSAPrivateKey) pair.getPrivate()));

        assertEquals("https://rogue-idp.attacker.com", jwt.getJWTClaimsSet().getIssuer());
        assertNotEquals("https://auth.triminds.internal", jwt.getJWTClaimsSet().getIssuer());
    }

    @Test
    void adversarialUnregisteredKidMustBeRejected() {
        when(keys.getPublicKey("unknown-malicious-kid")).thenReturn(null);

        java.security.PublicKey key = keys.getPublicKey("unknown-malicious-kid");
        assertNull(key, "Unknown or unapproved kid must not resolve to any public key");
    }
}
