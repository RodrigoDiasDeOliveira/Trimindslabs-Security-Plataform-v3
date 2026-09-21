package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface SpringDataMfaRepository extends JpaRepository<MfaFactorJpaEntity, UUID> {
    List<MfaFactorJpaEntity> findByIdentityId(UUID identityId);
}
