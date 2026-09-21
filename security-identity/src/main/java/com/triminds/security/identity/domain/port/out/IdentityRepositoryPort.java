package com.triminds.security.identity.domain.port.out;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.List;
import java.util.Optional;

/**
 * Output port for persistent identity and MFA state.
 *
 * Recovered from the V2 security-identity architecture and retained as the
 * domain boundary for the V4 identity implementation.
 */
public interface IdentityRepositoryPort {
    Identity save(Identity identity);
    Optional<Identity> findById(UserId id);
    Optional<Identity> findByTenantAndUsername(TenantId tenantId, String username);
    Optional<Identity> findByTenantAndEmail(TenantId tenantId, String email);
    Optional<Identity> findByResetToken(String resetToken);
    List<Identity> findAllByTenant(TenantId tenantId);
    void saveMfaFactor(MfaFactor factor);
    List<MfaFactor> findMfaFactorsByIdentityId(UserId identityId);
}
