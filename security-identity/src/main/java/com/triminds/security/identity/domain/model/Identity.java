package com.triminds.security.identity.domain.model;

import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Identity Aggregate Root.
 * Enforces Zero Trust user lifecycle, tenant isolation, and credential security.
 */
public class Identity {
    private final UserId id;
    private final OrganizationId organizationId;
    private final TenantId tenantId;
    private String fullName;
    private final String username;
    private String email;
    private String passwordHash;
    private AccountStatus status;
    private int failedLoginAttempts;
    private Instant lockedUntil;
    private final Set<SecurityRole> roles;
    private String passwordResetToken;
    private Instant passwordResetExpiresAt;
    private final Instant createdAt;
    private Instant updatedAt;

    public Identity(UserId id, OrganizationId organizationId, TenantId tenantId, String fullName, String username, String email, String passwordHash,
                    AccountStatus status, int failedLoginAttempts, Instant lockedUntil, Set<SecurityRole> roles,
                    String passwordResetToken, Instant passwordResetExpiresAt, Instant createdAt, Instant updatedAt) {
        this.id = Objects.requireNonNull(id, "id is required");
        this.organizationId = Objects.requireNonNull(organizationId, "organizationId is mandatory");
        this.tenantId = tenantId;
        this.fullName = fullName != null ? fullName : username;
        this.username = Objects.requireNonNull(username, "username is required");
        this.email = Objects.requireNonNull(email, "email is required");
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash is required");
        this.status = status != null ? status : AccountStatus.ACTIVE;
        this.failedLoginAttempts = failedLoginAttempts;
        this.lockedUntil = lockedUntil;
        this.roles = roles != null ? new HashSet<>(roles) : new HashSet<>();
        this.passwordResetToken = passwordResetToken;
        this.passwordResetExpiresAt = passwordResetExpiresAt;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
        this.updatedAt = updatedAt != null ? updatedAt : this.createdAt;
    }

    /** Legacy compatibility constructor for tenant-scoped callers. */
    public Identity(UserId id, TenantId tenantId, String fullName, String username, String email, String passwordHash,
                    AccountStatus status, int failedLoginAttempts, Instant lockedUntil, Set<SecurityRole> roles,
                    String passwordResetToken, Instant passwordResetExpiresAt, Instant createdAt, Instant updatedAt) {
        this(id, OrganizationId.random(), tenantId, fullName, username, email, passwordHash, status,
                failedLoginAttempts, lockedUntil, roles, passwordResetToken, passwordResetExpiresAt, createdAt, updatedAt);
    }

    /** Backward-compatible constructor for pre-V4 tests/fixtures. */
    public Identity(UserId id, TenantId tenantId, String username, String email, String passwordHash,
                    String status, int failedLoginAttempts, Instant lockedUntil,
                    Set<SecurityRole> roles, Instant createdAt) {
        this(id, tenantId, username, username, email, passwordHash,
                status == null ? AccountStatus.ACTIVE : AccountStatus.valueOf(status),
                failedLoginAttempts, lockedUntil, roles, null, null, createdAt, createdAt);
    }

    public static Identity create(OrganizationId organizationId, TenantId tenantId, String fullName, String username, String email, String passwordHash, Set<SecurityRole> roles) {
        return new Identity(UserId.random(), organizationId, tenantId, fullName, username, email, passwordHash,
                AccountStatus.ACTIVE, 0, null,
                roles != null && !roles.isEmpty() ? roles : Set.of(SecurityRole.STANDARD_USER),
                null, null, Instant.now(), Instant.now());
    }

    public static Identity create(TenantId tenantId, String fullName, String username, String email, String passwordHash, Set<SecurityRole> roles) {
        return new Identity(
                UserId.random(),
                OrganizationId.random(),
                tenantId,
                fullName,
                username,
                email,
                passwordHash,
                AccountStatus.ACTIVE,
                0,
                null,
                roles != null && !roles.isEmpty() ? roles : Set.of(SecurityRole.STANDARD_USER),
                null,
                null,
                Instant.now(),
                Instant.now()
        );
    }

    public static Identity create(TenantId tenantId, String username, String email, String passwordHash, Set<SecurityRole> roles) {
        return create(tenantId, username, username, email, passwordHash, roles);
    }

    public boolean isLocked() {
        if (status == AccountStatus.LOCKED) {
            return true;
        }
        return lockedUntil != null && lockedUntil.isAfter(Instant.now());
    }

    public boolean canAuthenticate() {
        return status == AccountStatus.ACTIVE && !isLocked();
    }

    public void recordFailedLogin(int maxAttempts, int lockoutMinutes) {
        this.failedLoginAttempts++;
        if (this.failedLoginAttempts >= maxAttempts) {
            this.lockedUntil = Instant.now().plusSeconds(lockoutMinutes * 60L);
            this.status = AccountStatus.LOCKED;
        }
        this.updatedAt = Instant.now();
    }

    public void resetFailedLogins() {
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        if (this.status == AccountStatus.LOCKED) {
            this.status = AccountStatus.ACTIVE;
        }
        this.updatedAt = Instant.now();
    }

    public void disable() {
        this.status = AccountStatus.DISABLED;
        this.updatedAt = Instant.now();
    }

    public void activate() {
        this.status = AccountStatus.ACTIVE;
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        this.updatedAt = Instant.now();
    }

    public void lock(int lockoutMinutes) {
        this.status = AccountStatus.LOCKED;
        this.lockedUntil = Instant.now().plusSeconds(lockoutMinutes * 60L);
        this.updatedAt = Instant.now();
    }

    public void updateProfile(String fullName, String email) {
        if (fullName != null && !fullName.isBlank()) {
            this.fullName = fullName;
        }
        if (email != null && !email.isBlank()) {
            this.email = email;
        }
        this.updatedAt = Instant.now();
    }

    public void setRoles(Set<SecurityRole> newRoles) {
        this.roles.clear();
        if (newRoles != null) {
            this.roles.addAll(newRoles);
        }
        this.updatedAt = Instant.now();
    }

    public void addRole(SecurityRole role) {
        if (role != null) {
            this.roles.add(role);
            this.updatedAt = Instant.now();
        }
    }

    public void removeRole(SecurityRole role) {
        if (role != null) {
            this.roles.remove(role);
            this.updatedAt = Instant.now();
        }
    }

    public void changePassword(String newPasswordHash) {
        this.passwordHash = Objects.requireNonNull(newPasswordHash, "passwordHash required");
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        this.passwordResetToken = null;
        this.passwordResetExpiresAt = null;
        this.updatedAt = Instant.now();
    }

    public void createPasswordResetToken(String token, int validityMinutes) {
        this.passwordResetToken = token;
        this.passwordResetExpiresAt = Instant.now().plusSeconds(validityMinutes * 60L);
        this.updatedAt = Instant.now();
    }

    public void generatePasswordResetToken(String token, Instant expiresAt) {
        this.passwordResetToken = token;
        this.passwordResetExpiresAt = expiresAt;
        this.updatedAt = Instant.now();
    }

    public boolean isPasswordResetTokenValid(String token) {
        if (token == null || this.passwordResetToken == null) {
            return false;
        }
        boolean matches = this.passwordResetToken.equals(token);
        boolean notExpired = this.passwordResetExpiresAt != null && this.passwordResetExpiresAt.isAfter(Instant.now());
        return matches && notExpired;
    }

    public void clearPasswordResetToken() {
        this.passwordResetToken = null;
        this.passwordResetExpiresAt = null;
        this.updatedAt = Instant.now();
    }

    // Getters
    public UserId getId() { return id; }
    public OrganizationId getOrganizationId() { return organizationId; }
    public TenantId getTenantId() { return tenantId; }
    public String getFullName() { return fullName; }
    public String getUsername() { return username; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public AccountStatus getStatus() { return status; }
    public int getFailedLoginAttempts() { return failedLoginAttempts; }
    public Instant getLockedUntil() { return lockedUntil; }
    public Set<SecurityRole> getRoles() { return Collections.unmodifiableSet(roles); }
    public String getPasswordResetToken() { return passwordResetToken; }
    public Instant getPasswordResetExpiresAt() { return passwordResetExpiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
