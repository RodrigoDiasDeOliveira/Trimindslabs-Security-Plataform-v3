package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface SpringDataIdentityRepository extends JpaRepository<IdentityJpaEntity, UUID> {
    Optional<IdentityJpaEntity> findByTenantIdAndUsername(UUID tenantId, String username);
    Optional<IdentityJpaEntity> findByTenantIdAndEmail(UUID tenantId, String email);
    Optional<IdentityJpaEntity> findByPasswordResetToken(String passwordResetToken);
    List<IdentityJpaEntity> findAllByTenantIdOrderByUsernameAsc(UUID tenantId);
    List<IdentityJpaEntity> findAllByUsername(String username);
}
