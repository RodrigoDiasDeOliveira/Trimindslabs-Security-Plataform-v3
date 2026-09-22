package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.*;
import org.junit.jupiter.api.Test;

import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class UserManagementServiceTest {

    private final TenantId tenant = TenantId.of(UUID.randomUUID());
    private final TenantId otherTenant = TenantId.of(UUID.randomUUID());
    private final UserId adminId = UserId.random();

    private final InMemoryRepository repository = new InMemoryRepository();
    private final PasswordEncoderPort encoder = new PasswordEncoderPort() {
        public String encode(String raw) { return "HASH:" + raw; }
        public boolean matches(String raw, String hash) { return ("HASH:" + raw).equals(hash); }
    };
    private final UserManagementService service = new UserManagementService(repository, encoder);

    private SecurityContext admin() {
        return SecurityContext.of(adminId, tenant, Set.of(SecurityRole.TENANT_ADMIN));
    }

    @Test
    void tenantAdminCanCreateAndListUser() {
        var created = service.createUser(tenant, "Alice", "alice", "alice@example.com", "secret",
                Set.of(SecurityRole.STANDARD_USER), admin());

        assertTrue(created.isSuccess());
        assertEquals(1, service.listIdentities(tenant, admin()).orElseThrow().size());
        assertEquals("HASH:secret", created.orElseThrow().getPasswordHash());
    }

    @Test
    void cannotCreateUserInAnotherTenant() {
        var result = service.createUser(otherTenant, "Alice", "alice", "alice@example.com", "secret",
                Set.of(SecurityRole.STANDARD_USER), admin());

        assertTrue(result.isFailure());
        assertEquals("FORBIDDEN", result.getError().orElseThrow());
    }

    @Test
    void cannotAssignRoleAboveCallerPrecedence() {
        var result = service.createUser(tenant, "Alice", "alice", "alice@example.com", "secret",
                Set.of(SecurityRole.SUPER_ADMIN), admin());

        assertTrue(result.isFailure());
        assertEquals("ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY", result.getError().orElseThrow());
    }

    @Test
    void userCanChangeOwnPasswordWithCurrentPassword() {
        Identity user = Identity.create(tenant, "Alice", "alice", "alice@example.com", "HASH:old",
                Set.of(SecurityRole.STANDARD_USER));
        repository.save(user);
        var actor = SecurityContext.of(user.getId(), tenant, Set.of(SecurityRole.STANDARD_USER));

        assertTrue(service.changePassword(tenant, user.getId(), "old", "new", actor).isSuccess());
        assertEquals("HASH:new", repository.findById(user.getId()).orElseThrow().getPasswordHash());
    }

    @Test
    void userCannotChangeOwnPasswordWithWrongCurrentPassword() {
        Identity user = Identity.create(tenant, "Alice", "alice", "alice@example.com", "HASH:old",
                Set.of(SecurityRole.STANDARD_USER));
        repository.save(user);
        var actor = SecurityContext.of(user.getId(), tenant, Set.of(SecurityRole.STANDARD_USER));

        var result = service.changePassword(tenant, user.getId(), "wrong", "new", actor);

        assertTrue(result.isFailure());
        assertEquals("CURRENT_PASSWORD_INVALID", result.getError().orElseThrow());
    }

    @Test
    void resetTokenIsSingleUseAfterPasswordChange() {
        Identity user = Identity.create(tenant, "Alice", "alice", "alice@example.com", "HASH:old",
                Set.of(SecurityRole.STANDARD_USER));
        repository.save(user);

        String token = service.requestPasswordReset(tenant, "alice").orElseThrow();
        assertTrue(service.confirmPasswordReset(token, "new").isSuccess());
        assertTrue(service.confirmPasswordReset(token, "again").isFailure());
    }

    private static final class InMemoryRepository implements IdentityRepositoryPort {
        private final Map<UUID, Identity> data = new HashMap<>();
        public Identity save(Identity identity) { data.put(identity.getId().value(), identity); return identity; }
        public Optional<Identity> findById(UserId id) { return Optional.ofNullable(data.get(id.value())); }
        public List<Identity> findByUsername(String u) {
            return data.values().stream().filter(i -> i.getUsername().equals(u)).toList();
        }
        public Optional<Identity> findByTenantAndUsername(TenantId t, String u) {
            return data.values().stream().filter(i -> i.getTenantId().equals(t) && i.getUsername().equals(u)).findFirst();
        }
        public Optional<Identity> findByTenantAndEmail(TenantId t, String e) {
            return data.values().stream().filter(i -> i.getTenantId().equals(t) && i.getEmail().equals(e)).findFirst();
        }
        public Optional<Identity> findByResetToken(String token) {
            return data.values().stream().filter(i -> token.equals(i.getPasswordResetToken())).findFirst();
        }
        public List<Identity> findAllByTenant(TenantId t) {
            return data.values().stream().filter(i -> i.getTenantId().equals(t)).toList();
        }
        public void saveMfaFactor(MfaFactor factor) {}
        public List<MfaFactor> findMfaFactorsByIdentityId(UserId id) { return List.of(); }
    }
}
