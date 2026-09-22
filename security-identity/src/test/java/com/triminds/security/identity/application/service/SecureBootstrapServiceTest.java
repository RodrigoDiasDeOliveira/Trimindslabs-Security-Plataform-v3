package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.out.BootstrapRepositoryPort;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.identity.domain.port.out.OrganizationRepositoryPort;
import com.triminds.security.shared.domain.SecurityRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class SecureBootstrapServiceTest {

    private BootstrapRepositoryPort bootstrapRepository;
    private IdentityRepositoryPort identityRepository;
    private PasswordEncoderPort passwordEncoder;
    private OrganizationRepositoryPort organizationRepository;
    private SecureBootstrapService service;

    @BeforeEach
    void setUp() {
        bootstrapRepository = mock(BootstrapRepositoryPort.class);
        organizationRepository = mock(OrganizationRepositoryPort.class);
        identityRepository = mock(IdentityRepositoryPort.class);
        passwordEncoder = mock(PasswordEncoderPort.class);
        service = new SecureBootstrapService(bootstrapRepository, identityRepository, organizationRepository, passwordEncoder, true, "correct-bootstrap-secret");
    }

    @Test
    void rejectsWhenSecretIsInvalid() {
        var result = service.bootstrap("wrong", "acme", "Acme", "admin", "admin@acme.test", "StrongPassword123");
        assertFalse(result.isSuccess());
        assertEquals(Optional.of("INVALID_BOOTSTRAP_CREDENTIAL"), result.getError());
        verifyNoInteractions(bootstrapRepository, identityRepository, organizationRepository, passwordEncoder);
    }

    @Test
    void rejectsWhenBootstrapWasAlreadyConsumed() {
        when(bootstrapRepository.lockState()).thenReturn(Optional.of(
                new BootstrapRepositoryPort.BootstrapState(true, UUID.randomUUID(), UUID.randomUUID())));

        var result = service.bootstrap("correct-bootstrap-secret", "acme", "Acme", "admin", "admin@acme.test", "StrongPassword123");
        assertFalse(result.isSuccess());
        assertEquals(Optional.of("BOOTSTRAP_ALREADY_CONSUMED"), result.getError());
        verify(bootstrapRepository).lockState();
        verify(bootstrapRepository, never()).hasExistingIdentities();
    }

    @Test
    void rejectsWhenIdentityStoreIsNotEmpty() {
        when(bootstrapRepository.lockState()).thenReturn(Optional.of(
                new BootstrapRepositoryPort.BootstrapState(false, null, null)));
        when(bootstrapRepository.hasExistingIdentities()).thenReturn(true);

        var result = service.bootstrap("correct-bootstrap-secret", "acme", "Acme", "admin", "admin@acme.test", "StrongPassword123");
        assertFalse(result.isSuccess());
        assertEquals(Optional.of("IDENTITY_STORE_NOT_EMPTY"), result.getError());
        verify(bootstrapRepository, never()).createTenant(any(), anyString(), anyString());
    }

    @Test
    void createsFirstTenantAndTenantAdminWithNoClientSelectedRoles() {
        UUID organizationId = UUID.randomUUID();
        UUID tenantId = UUID.randomUUID();
        when(bootstrapRepository.lockState()).thenReturn(Optional.of(
                new BootstrapRepositoryPort.BootstrapState(false, null, null)));
        when(bootstrapRepository.hasExistingIdentities()).thenReturn(false);
        when(organizationRepository.createOrganization("org-acme", "Acme")).thenReturn(organizationId);
        when(bootstrapRepository.createTenant(organizationId, "acme", "Acme")).thenReturn(tenantId);
        when(passwordEncoder.encode("StrongPassword123")).thenReturn("argon2-hash");
        when(identityRepository.save(any(Identity.class))).thenAnswer(invocation -> invocation.getArgument(0));

        var result = service.bootstrap("correct-bootstrap-secret", "acme", "Acme", "admin", "admin@acme.test", "StrongPassword123");

        assertTrue(result.isSuccess());
        var identity = result.getValue().orElseThrow().adminIdentity();
        assertEquals(organizationId, identity.getOrganizationId().value());
        assertEquals(tenantId.toString(), identity.getTenantId().value().toString());
        assertEquals(Set.of(SecurityRole.TENANT_ADMIN), identity.getRoles());
        assertEquals("argon2-hash", identity.getPasswordHash());

        verify(passwordEncoder).encode("StrongPassword123");
        verify(bootstrapRepository).consume(eq(tenantId), any(UUID.class));
    }

    @Test
    void rejectsWeakPasswordBeforeDatabaseMutation() {
        var result = service.bootstrap("correct-bootstrap-secret", "acme", "Acme", "admin", "admin@acme.test", "short");
        assertFalse(result.isSuccess());
        assertEquals(Optional.of("WEAK_BOOTSTRAP_PASSWORD"), result.getError());
        verifyNoInteractions(bootstrapRepository, identityRepository, passwordEncoder);
    }

    @Test
    void doesNotPersistPlaintextPassword() {
        when(bootstrapRepository.lockState()).thenReturn(Optional.of(
                new BootstrapRepositoryPort.BootstrapState(false, null, null)));
        when(bootstrapRepository.hasExistingIdentities()).thenReturn(false);
        UUID organizationId = UUID.randomUUID();
        UUID tenantId = UUID.randomUUID();
        when(organizationRepository.createOrganization("org-acme", "Acme")).thenReturn(organizationId);
        when(bootstrapRepository.createTenant(organizationId, "acme", "Acme")).thenReturn(tenantId);
        when(passwordEncoder.encode(anyString())).thenReturn("argon2-hash");
        when(identityRepository.save(any(Identity.class))).thenAnswer(invocation -> invocation.getArgument(0));

        service.bootstrap("correct-bootstrap-secret", "acme", "Acme", "admin", "admin@acme.test", "StrongPassword123");

        ArgumentCaptor<Identity> captor = ArgumentCaptor.forClass(Identity.class);
        verify(identityRepository).save(captor.capture());
        assertEquals("argon2-hash", captor.getValue().getPasswordHash());
        assertNotEquals("StrongPassword123", captor.getValue().getPasswordHash());
    }
}
