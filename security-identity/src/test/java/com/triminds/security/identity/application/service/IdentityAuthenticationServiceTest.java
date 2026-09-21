package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class IdentityAuthenticationServiceTest {

    private IdentityRepositoryPort repository;
    private PasswordEncoderPort passwordEncoder;
    private IdentityAuthenticationService service;

    private final TenantId tenant = TenantId.of("11111111-1111-1111-1111-111111111111");

    @BeforeEach
    void setUp() {
        repository = mock(IdentityRepositoryPort.class);
        passwordEncoder = mock(PasswordEncoderPort.class);
        service = new IdentityAuthenticationService(repository, passwordEncoder);
    }

    private Identity identity(String status) {
        return new Identity(
                com.triminds.security.shared.domain.UserId.random(),
                tenant,
                "admin",
                "admin@example.test",
                "$argon2id$v=19$m=65536,t=3,p=4$hash",
                status,
                0,
                null,
                Set.of(SecurityRole.TENANT_ADMIN),
                Instant.now());
    }

    @Test
    void unknownIdentityMustReturnGenericInvalidCredentials() {
        when(repository.findByTenantAndUsername(tenant, "missing")).thenReturn(java.util.Optional.empty());

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(tenant, "missing", "wrong");

        assertTrue(result.isFailure());
        assertEquals("INVALID_CREDENTIALS", result.getError().orElseThrow());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void wrongPasswordMustNotReturnIdentity() {
        Identity identity = identity("ACTIVE");
        when(repository.findByTenantAndUsername(tenant, "admin")).thenReturn(java.util.Optional.of(identity));
        when(passwordEncoder.matches("wrong", identity.getPasswordHash())).thenReturn(false);

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(tenant, "admin", "wrong");

        assertTrue(result.isFailure());
        assertEquals("INVALID_CREDENTIALS", result.getError().orElseThrow());
    }

    @Test
    void suspendedIdentityMustNotAuthenticate() {
        Identity identity = identity("SUSPENDED");
        when(repository.findByTenantAndUsername(tenant, "admin")).thenReturn(java.util.Optional.of(identity));

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(tenant, "admin", "correct");

        assertTrue(result.isFailure());
        assertEquals("IDENTITY_NOT_AUTHENTICABLE", result.getError().orElseThrow());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void lockedIdentityMustNotAuthenticate() {
        Identity identity = new Identity(
                com.triminds.security.shared.domain.UserId.random(), tenant, "admin",
                "admin@example.test", "hash", "LOCKED", 5,
                Instant.now().plusSeconds(900), Set.of(SecurityRole.TENANT_ADMIN), Instant.now());

        when(repository.findByTenantAndUsername(tenant, "admin")).thenReturn(java.util.Optional.of(identity));

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(tenant, "admin", "correct");

        assertTrue(result.isFailure());
        assertEquals("IDENTITY_NOT_AUTHENTICABLE", result.getError().orElseThrow());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void validPersistedIdentityReturnsAuthoritativeTenantAndRoles() {
        Identity identity = identity("ACTIVE");
        when(repository.findByTenantAndUsername(tenant, "admin")).thenReturn(java.util.Optional.of(identity));
        when(passwordEncoder.matches("correct", identity.getPasswordHash())).thenReturn(true);
        when(repository.findMfaFactorsByIdentityId(identity.getId())).thenReturn(java.util.List.of());

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(tenant, "admin", "correct");

        assertTrue(result.isSuccess());
        var verified = result.getValue().orElseThrow();
        assertEquals(identity.getId().toString(), verified.id());
        assertEquals(tenant.toString(), verified.tenantId());
        assertEquals(Set.of("ROLE_TENANT_ADMIN"), verified.roles());
        assertFalse(verified.mfaEnabled());
    }

    @Test
    void differentTenantCannotResolveIdentity() {
        TenantId otherTenant = TenantId.of("22222222-2222-2222-2222-222222222222");
        when(repository.findByTenantAndUsername(otherTenant, "admin")).thenReturn(java.util.Optional.empty());

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                service.verifyCredentials(otherTenant, "admin", "correct");

        assertTrue(result.isFailure());
        assertEquals("INVALID_CREDENTIALS", result.getError().orElseThrow());
    }
}
