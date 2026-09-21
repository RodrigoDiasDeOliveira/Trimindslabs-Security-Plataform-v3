package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Component
public class PostgresIdentityRepositoryAdapter implements IdentityRepositoryPort {

    private final SpringDataIdentityRepository identityRepository;
    private final SpringDataMfaRepository mfaRepository;

    public PostgresIdentityRepositoryAdapter(
            SpringDataIdentityRepository identityRepository,
            SpringDataMfaRepository mfaRepository) {
        this.identityRepository = identityRepository;
        this.mfaRepository = mfaRepository;
    }

    @Override
    public Identity save(Identity identity) {
        return toDomain(identityRepository.saveAndFlush(toEntity(identity)));
    }

    @Override
    public Optional<Identity> findById(UserId id) {
        return identityRepository.findById(id.value()).map(this::toDomain);
    }

    @Override
    public Optional<Identity> findByTenantAndUsername(TenantId tenantId, String username) {
        return identityRepository.findByTenantIdAndUsername(tenantId.value(), username).map(this::toDomain);
    }

    @Override
    public Optional<Identity> findByTenantAndEmail(TenantId tenantId, String email) {
        return identityRepository.findByTenantIdAndEmail(tenantId.value(), email).map(this::toDomain);
    }

    @Override
    public Optional<Identity> findByResetToken(String token) {
        return identityRepository.findByPasswordResetToken(token).map(this::toDomain);
    }

    @Override
    public List<Identity> findAllByTenant(TenantId tenantId) {
        return identityRepository.findAllByTenantIdOrderByUsernameAsc(tenantId.value())
                .stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    public List<Identity> findByUsername(String username) {
        return identityRepository.findAllByUsername(username)
                .stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    public void saveMfaFactor(MfaFactor factor) {
        MfaFactorJpaEntity e = new MfaFactorJpaEntity();
        e.setId(factor.getId());
        e.setIdentityId(factor.getIdentityId().value());
        e.setFactorType(factor.getFactorType());
        e.setSecretEncrypted(factor.getSecretEncrypted());
        e.setStatus(factor.getStatus());
        e.setLastUsedAt(factor.getLastUsedAt());
        e.setCreatedAt(factor.getCreatedAt());
        mfaRepository.save(e);
    }

    @Override
    public List<MfaFactor> findMfaFactorsByIdentityId(UserId id) {
        return mfaRepository.findByIdentityId(id.value()).stream()
                .map(e -> new MfaFactor(
                        e.getId(),
                        UserId.of(e.getIdentityId()),
                        e.getFactorType(),
                        e.getSecretEncrypted(),
                        e.getStatus(),
                        e.getLastUsedAt(),
                        e.getCreatedAt()))
                .collect(Collectors.toList());
    }

    private IdentityJpaEntity toEntity(Identity d) {
        IdentityJpaEntity e = new IdentityJpaEntity();
        e.setId(d.getId().value());
        e.setOrganizationId(d.getOrganizationId().value());
        e.setTenantId(d.getTenantId() == null ? null : d.getTenantId().value());
        e.setFullName(d.getFullName());
        e.setUsername(d.getUsername());
        e.setEmail(d.getEmail());
        e.setPasswordHash(d.getPasswordHash());
        e.setStatus(d.getStatus().name());
        e.setFailedLoginAttempts(d.getFailedLoginAttempts());
        e.setLockedUntil(d.getLockedUntil());
        e.setRoles(d.getRoles().stream().map(SecurityRole::getAuthority).collect(Collectors.toSet()));
        e.setPasswordResetToken(d.getPasswordResetToken());
        e.setPasswordResetExpiresAt(d.getPasswordResetExpiresAt());
        e.setCreatedAt(d.getCreatedAt());
        e.setUpdatedAt(d.getUpdatedAt());
        return e;
    }

    private Identity toDomain(IdentityJpaEntity e) {
        return new Identity(
                UserId.of(e.getId()),
                OrganizationId.of(e.getOrganizationId()),
                e.getTenantId() == null ? null : TenantId.of(e.getTenantId()),
                e.getFullName(),
                e.getUsername(),
                e.getEmail(),
                e.getPasswordHash(),
                AccountStatus.valueOf(e.getStatus()),
                e.getFailedLoginAttempts(),
                e.getLockedUntil(),
                SecurityRole.fromAuthorities(e.getRoles()),
                e.getPasswordResetToken(),
                e.getPasswordResetExpiresAt(),
                e.getCreatedAt(),
                e.getUpdatedAt());
    }
}
