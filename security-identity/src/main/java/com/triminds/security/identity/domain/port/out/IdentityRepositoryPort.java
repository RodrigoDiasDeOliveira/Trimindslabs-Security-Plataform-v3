package com.triminds.security.identity.domain.port.out;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

import java.util.List;
import java.util.Optional;

public interface IdentityRepositoryPort {
    Identity save(Identity identity);
    Optional<Identity> findById(UserId id);
    Optional<Identity> findByTenantAndUsername(TenantId tenantId, String username);
    Optional<Identity> findByTenantAndEmail(TenantId tenantId, String email);
    Optional<Identity> findByResetToken(String resetToken);
    List<Identity> findAllByTenant(TenantId tenantId);

    /**
     * Used only for context resolution during authentication.
     * The caller cannot choose the tenant; the Identity Service determines it.
     */
    List<Identity> findByUsername(String username);

    void saveMfaFactor(MfaFactor factor);
    List<MfaFactor> findMfaFactorsByIdentityId(UserId identityId);
}
