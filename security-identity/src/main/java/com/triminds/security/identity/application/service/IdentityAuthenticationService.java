package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.stream.Collectors;

@Service
public class IdentityAuthenticationService implements VerifyCredentialsUseCase {
    private final IdentityRepositoryPort identityRepository;
    private final PasswordEncoderPort passwordEncoder;

    public IdentityAuthenticationService(IdentityRepositoryPort identityRepository,
                                          PasswordEncoderPort passwordEncoder) {
        this.identityRepository = identityRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public Result<VerifiedIdentity, String> verifyCredentials(
            TenantId tenantId, String username, String rawPassword) {
        if (tenantId == null || username == null || username.isBlank()
                || rawPassword == null || rawPassword.isBlank()) {
            return Result.failure("INVALID_CREDENTIALS");
        }

        return identityRepository.findByTenantAndUsername(tenantId, username)
                .map(identity -> verify(identity, rawPassword))
                .orElseGet(() -> Result.failure("INVALID_CREDENTIALS"));
    }

    @Override
    public Result<VerifiedIdentity, String> verifyCredentials(
            String username, String rawPassword) {
        if (username == null || username.isBlank()
                || rawPassword == null || rawPassword.isBlank()) {
            return Result.failure("INVALID_CREDENTIALS");
        }

        List<Identity> candidates = identityRepository.findByUsername(username);

        // Never guess a tenant when the username exists in more than one
        // tenant. The client cannot select the security boundary.
        if (candidates.size() != 1) {
            return Result.failure(candidates.isEmpty()
                    ? "INVALID_CREDENTIALS"
                    : "AUTHENTICATION_CONTEXT_REQUIRED");
        }

        return verify(candidates.getFirst(), rawPassword);
    }

    private Result<VerifiedIdentity, String> verify(Identity identity, String rawPassword) {
        if (identity.getStatus() != AccountStatus.ACTIVE || identity.isLocked()) {
            return Result.failure("IDENTITY_NOT_AUTHENTICABLE");
        }

        if (!passwordEncoder.matches(rawPassword, identity.getPasswordHash())) {
            return Result.failure("INVALID_CREDENTIALS");
        }

        return Result.success(new VerifiedIdentity(
                identity.getId().toString(),
                identity.getOrganizationId().toString(),
                identity.getTenantId() == null ? null : identity.getTenantId().toString(),
                identity.getEmail(),
                identity.getRoles().stream()
                        .map(SecurityRole::getAuthority)
                        .collect(Collectors.toUnmodifiableSet()),
                !identityRepository.findMfaFactorsByIdentityId(identity.getId()).isEmpty()
        ));
    }
}
