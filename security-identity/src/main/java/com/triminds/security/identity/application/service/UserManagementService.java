package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.UserManagementUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityContext;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Application service for the enterprise user-management lifecycle.
 *
 * Authorization is enforced from the verified SecurityContext, never from
 * request parameters. Persistence remains behind IdentityRepositoryPort.
 */
@Service
public class UserManagementService implements UserManagementUseCase {

    private static final int RESET_TOKEN_VALIDITY_MINUTES = 30;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final IdentityRepositoryPort repository;
    private final PasswordEncoderPort passwordEncoder;

    public UserManagementService(IdentityRepositoryPort repository, PasswordEncoderPort passwordEncoder) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public Result<Identity, String> createUser(TenantId tenantId, String fullName, String username,
                                                String email, String rawPassword, Set<SecurityRole> roles,
                                                SecurityContext actor) {
        Result<Void, String> auth = requireTenantAdmin(actor, tenantId);
        if (auth.isFailure()) return Result.failure(auth.getError().orElse("FORBIDDEN"));

        if (username == null || username.isBlank() || email == null || email.isBlank() || rawPassword == null || rawPassword.isBlank()) {
            return Result.failure("USERNAME_EMAIL_PASSWORD_REQUIRED");
        }

        Set<SecurityRole> requested = normalizeRoles(roles);
        for (SecurityRole role : requested) {
            if (role == SecurityRole.ANONYMOUS || !actor.canAssignRole(role)) {
                return Result.failure("ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY");
            }
        }

        if (repository.findByTenantAndUsername(tenantId, username).isPresent()) {
            return Result.failure("USERNAME_ALREADY_EXISTS");
        }
        if (repository.findByTenantAndEmail(tenantId, email).isPresent()) {
            return Result.failure("EMAIL_ALREADY_EXISTS");
        }

        Identity identity = Identity.create(
                tenantId, fullName, username, email, passwordEncoder.encode(rawPassword), requested);
        return Result.success(repository.save(identity));
    }

    @Override
    @Transactional
    public Result<Identity, String> updateProfile(TenantId tenantId, UserId userId, String fullName,
                                                   String email, SecurityContext actor) {
        Result<Identity, String> target = authorizedTarget(tenantId, userId, actor);
        if (target.isFailure()) return target;

        Identity identity = target.getValue().orElseThrow();
        if (email != null && !email.isBlank()) {
            var existing = repository.findByTenantAndEmail(tenantId, email);
            if (existing.isPresent() && !existing.get().getId().equals(userId)) {
                return Result.failure("EMAIL_ALREADY_EXISTS");
            }
        }
        identity.updateProfile(fullName, email);
        return Result.success(repository.save(identity));
    }

    @Override
    @Transactional
    public Result<Identity, String> updateStatus(TenantId tenantId, UserId userId, AccountStatus status,
                                                  SecurityContext actor) {
        if (actor == null || tenantId == null || userId == null || !actor.canAdministerTenant(tenantId)) {
            return Result.failure("FORBIDDEN");
        }
        Result<Identity, String> target = authorizedTarget(tenantId, userId, actor);
        if (target.isFailure()) return target;

        if (status == null) return Result.failure("STATUS_REQUIRED");
        Identity identity = target.getValue().orElseThrow();

        if (status == AccountStatus.ACTIVE) identity.activate();
        else if (status == AccountStatus.DISABLED) identity.disable();
        else identity.lock(30);

        return Result.success(repository.save(identity));
    }

    @Override
    @Transactional
    public Result<Identity, String> assignRoles(TenantId tenantId, UserId userId, Set<SecurityRole> roles,
                                                SecurityContext actor) {
        Result<Identity, String> target = authorizedTarget(tenantId, userId, actor);
        if (target.isFailure()) return target;

        Set<SecurityRole> requested = normalizeRoles(roles);
        for (SecurityRole role : requested) {
            if (role == SecurityRole.ANONYMOUS || !actor.canAssignRole(role)) {
                return Result.failure("ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY");
            }
        }

        Identity identity = target.getValue().orElseThrow();
        identity.setRoles(requested);
        return Result.success(repository.save(identity));
    }

    @Override
    @Transactional
    public Result<Identity, String> removeRole(TenantId tenantId, UserId userId, SecurityRole role,
                                               SecurityContext actor) {
        Result<Identity, String> target = authorizedTarget(tenantId, userId, actor);
        if (target.isFailure()) return target;
        if (role == null || role == SecurityRole.ANONYMOUS) return Result.failure("INVALID_ROLE");
        if (!actor.canAssignRole(role)) return Result.failure("ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY");

        Identity identity = target.getValue().orElseThrow();
        identity.removeRole(role);
        if (identity.getRoles().isEmpty()) identity.addRole(SecurityRole.STANDARD_USER);
        return Result.success(repository.save(identity));
    }

    @Override
    @Transactional
    public Result<Void, String> changePassword(TenantId tenantId, UserId userId, String currentPassword,
                                                String newPassword, SecurityContext actor) {
        Result<Identity, String> target = authorizedTarget(tenantId, userId, actor);
        if (target.isFailure()) return Result.failure(target.getError().orElse("FORBIDDEN"));

        if (newPassword == null || newPassword.isBlank()) return Result.failure("NEW_PASSWORD_REQUIRED");
        Identity identity = target.getValue().orElseThrow();

        boolean self = actor.userId().equals(userId);
        if (self && !passwordEncoder.matches(currentPassword, identity.getPasswordHash())) {
            return Result.failure("CURRENT_PASSWORD_INVALID");
        }

        identity.changePassword(passwordEncoder.encode(newPassword));
        repository.save(identity);
        return Result.success();
    }

    @Override
    @Transactional
    public Result<String, String> requestPasswordReset(TenantId tenantId, String emailOrUsername) {
        if (emailOrUsername == null || emailOrUsername.isBlank()) return Result.failure("IDENTIFIER_REQUIRED");

        var identity = repository.findByTenantAndEmail(tenantId, emailOrUsername)
                .or(() -> repository.findByTenantAndUsername(tenantId, emailOrUsername));

        if (identity.isEmpty()) return Result.failure("IDENTITY_NOT_FOUND");

        String token = generateResetToken();
        Identity target = identity.get();
        target.createPasswordResetToken(token, RESET_TOKEN_VALIDITY_MINUTES);
        repository.save(target);

        return Result.success(token);
    }

    @Override
    @Transactional
    public Result<Void, String> confirmPasswordReset(String resetToken, String newPassword) {
        if (resetToken == null || resetToken.isBlank()) return Result.failure("RESET_TOKEN_REQUIRED");
        if (newPassword == null || newPassword.isBlank()) return Result.failure("NEW_PASSWORD_REQUIRED");

        var identity = repository.findByResetToken(resetToken);
        if (identity.isEmpty() || !identity.get().isPasswordResetTokenValid(resetToken)) {
            return Result.failure("INVALID_OR_EXPIRED_RESET_TOKEN");
        }

        Identity target = identity.get();
        target.changePassword(passwordEncoder.encode(newPassword));
        repository.save(target);
        return Result.success();
    }

    @Override
    @Transactional(readOnly = true)
    public Result<Identity, String> getIdentity(TenantId tenantId, UserId userId, SecurityContext actor) {
        return authorizedTarget(tenantId, userId, actor);
    }

    @Override
    @Transactional(readOnly = true)
    public Result<List<Identity>, String> listIdentities(TenantId tenantId, SecurityContext actor) {
        Result<Void, String> auth = requireTenantAdmin(actor, tenantId);
        if (auth.isFailure()) return Result.failure(auth.getError().orElse("FORBIDDEN"));
        return Result.success(repository.findAllByTenant(tenantId));
    }

    private Result<Identity, String> authorizedTarget(TenantId tenantId, UserId userId, SecurityContext actor) {
        if (actor == null || tenantId == null || userId == null) return Result.failure("INVALID_SECURITY_CONTEXT");
        if (!actor.canAdministerTenant(tenantId) && !actor.userId().equals(userId)) {
            return Result.failure("FORBIDDEN");
        }
        return repository.findById(userId)
                .filter(identity -> identity.getTenantId().equals(tenantId))
                .map(Result::<Identity, String>success)
                .orElseGet(() -> Result.failure("IDENTITY_NOT_FOUND"));
    }

    private Result<Void, String> requireTenantAdmin(SecurityContext actor, TenantId tenantId) {
        if (actor == null || !actor.canAdministerTenant(tenantId)) return Result.failure("FORBIDDEN");
        return Result.success();
    }

    private Set<SecurityRole> normalizeRoles(Set<SecurityRole> roles) {
        if (roles == null || roles.isEmpty()) return new HashSet<>(Set.of(SecurityRole.STANDARD_USER));
        return new HashSet<>(roles);
    }

    private String generateResetToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
