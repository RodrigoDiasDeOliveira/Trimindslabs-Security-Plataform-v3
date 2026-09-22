package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.identity.infrastructure.adapter.out.persistence.PostgresBootstrapRepositoryAdapter;
import com.triminds.security.identity.infrastructure.adapter.out.persistence.PostgresOrganizationRepositoryAdapter;
import com.triminds.security.identity.infrastructure.adapter.out.persistence.PostgresIdentityRepositoryAdapter;
import com.triminds.security.identity.infrastructure.adapter.out.persistence.SpringDataIdentityRepository;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import de.mkammerer.argon2.Argon2;
import de.mkammerer.argon2.Argon2Factory;
import de.mkammerer.argon2.Argon2Factory.Argon2Types;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@Testcontainers
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({SecureBootstrapService.class, IdentityAuthenticationService.class,
        PostgresBootstrapRepositoryAdapter.class, PostgresOrganizationRepositoryAdapter.class, PostgresIdentityRepositoryAdapter.class,
        SecureBootstrapPostgresIntegrationTest.TestPasswordEncoderConfig.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class SecureBootstrapPostgresIntegrationTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("triminds_identity")
            .withUsername("triminds")
            .withPassword("integration-test-password");

    @org.springframework.test.context.DynamicPropertySource
    static void postgresProperties(org.springframework.test.context.DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("spring.flyway.enabled", () -> "true");
        registry.add("triminds.identity.bootstrap.enabled", () -> "true");
        registry.add("triminds.identity.bootstrap.secret", () -> "integration-secret");
    }

    @Autowired SecureBootstrapService bootstrapService;
    @Autowired JdbcTemplate jdbc;
    @Autowired SpringDataIdentityRepository identityRepository;
    @Autowired PlatformTransactionManager transactionManager;
    @Autowired IdentityAuthenticationService authenticationService;

    @Test
    void bootstrapCommitsTenantIdentityRoleAndConsumption() {
        var result = bootstrapService.bootstrap("integration-secret", "acme-eu", "ACME Europe",
                "admin", "admin@acme.example", "StrongBootstrapPassword!2026");

        assertTrue(result.isSuccess());
        var bootstrap = result.getValue().orElseThrow();
        var identityId = bootstrap.adminIdentity().getId().value();

        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM tenants WHERE id = ?", Integer.class, bootstrap.tenantId()));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM identities WHERE id = ?", Integer.class, identityId));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM identity_roles WHERE identity_id = ? AND role_name = ?",
                Integer.class, identityId, SecurityRole.TENANT_ADMIN.getAuthority()));
        assertTrue(jdbc.queryForObject("SELECT consumed_at IS NOT NULL FROM bootstrap_state WHERE id = 1", Boolean.class));

        var persistedHash = identityRepository.findById(identityId).orElseThrow().getPasswordHash();
        assertTrue(persistedHash.startsWith("$argon2id$"));
        assertTrue(Argon2Factory.create(Argon2Types.ARGON2id)
                .verify(persistedHash, "StrongBootstrapPassword!2026".toCharArray()));
        assertEquals(Set.of(SecurityRole.TENANT_ADMIN), bootstrap.adminIdentity().getRoles());
        var verified = authenticationService.verifyCredentials(
                TenantId.of(bootstrap.tenantId()), "admin", "StrongBootstrapPassword!2026");
        assertTrue(verified.isSuccess());
        var authenticated = verified.getValue().orElseThrow();
        assertEquals(bootstrap.tenantId().toString(), authenticated.tenantId());
        assertEquals(bootstrap.adminIdentity().getId().toString(), authenticated.id());
        assertEquals("admin@acme.example", authenticated.email());
        assertEquals(Set.of(SecurityRole.TENANT_ADMIN.getAuthority()), authenticated.roles());
        assertFalse(authenticated.mfaEnabled());
    }

    @Test
    void identityPersistenceFailureRollsBackTenantAndBootstrapConsumption() {
        PasswordEncoderPort passwordEncoder = TestPasswordEncoderConfig.encoder();
        IdentityRepositoryPort failingRepository = mock(IdentityRepositoryPort.class);
        when(failingRepository.save(any())).thenThrow(new IllegalStateException("simulated persistence failure"));

        SecureBootstrapService failingService = new SecureBootstrapService(
                new PostgresBootstrapRepositoryAdapter(jdbc), failingRepository,
                new PostgresOrganizationRepositoryAdapter(jdbc), passwordEncoder, true, "integration-secret");

        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        assertThrows(IllegalStateException.class, () -> tx.executeWithoutResult(status ->
                failingService.bootstrap("integration-secret", "rollback-eu", "Rollback Tenant",
                        "admin", "admin@rollback.example", "StrongBootstrapPassword!2026")
                        .getValue().orElseThrow()));

        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM tenants WHERE tenant_key = ?", Integer.class, "rollback-eu"));
        assertFalse(jdbc.queryForObject("SELECT consumed_at IS NOT NULL FROM bootstrap_state WHERE id = 1", Boolean.class));
    }

    @TestConfiguration
    static class TestPasswordEncoderConfig {
        @Bean
        PasswordEncoderPort passwordEncoder() {
            return encoder();
        }

        static PasswordEncoderPort encoder() {
            Argon2 argon2 = Argon2Factory.create(Argon2Types.ARGON2id, 16, 32);
            return new PasswordEncoderPort() {
                @Override
                public String encode(String rawPassword) {
                    return argon2.hash(3, 65536, 4, rawPassword.toCharArray());
                }

                @Override
                public boolean matches(String rawPassword, String encodedPassword) {
                    return argon2.verify(encodedPassword, rawPassword.toCharArray());
                }
            };
        }
    }
}
