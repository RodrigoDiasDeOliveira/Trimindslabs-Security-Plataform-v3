package com.triminds.security.identity.domain.port.in;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityContext;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.List;
import java.util.Set;

/**
 * Inbound port for enterprise identity and access management lifecycle.
 * Protects against privilege escalation, BOLA/IDOR, cross-tenant leakage, and unauthenticated parameter injection.
 */
public interface UserManagementUseCase {

    Result<Identity, String> createUser(
            TenantId tenantId,
            String fullName,
            String username,
            String email,
            String rawPassword,
            Set<SecurityRole> roles,
            SecurityContext actor
    );

    Result<Identity, String> updateProfile(
            TenantId tenantId,
            UserId userId,
            String fullName,
            String email,
            SecurityContext actor
    );

    Result<Identity, String> updateStatus(
            TenantId tenantId,
            UserId userId,
            AccountStatus status,
            SecurityContext actor
    );

    Result<Identity, String> assignRoles(
            TenantId tenantId,
            UserId userId,
            Set<SecurityRole> roles,
            SecurityContext actor
    );

    Result<Identity, String> removeRole(
            TenantId tenantId,
            UserId userId,
            SecurityRole role,
            SecurityContext actor
    );

    Result<Void, String> changePassword(
            TenantId tenantId,
            UserId userId,
            String currentPassword,
            String newPassword,
            SecurityContext actor
    );

    Result<String, String> requestPasswordReset(
            TenantId tenantId,
            String emailOrUsername
    );

    Result<Void, String> confirmPasswordReset(
            String resetToken,
            String newPassword
    );

    Result<Identity, String> getIdentity(
            TenantId tenantId,
            UserId userId,
            SecurityContext actor
    );

    Result<List<Identity>, String> listIdentities(
            TenantId tenantId,
            SecurityContext actor
    );
}
