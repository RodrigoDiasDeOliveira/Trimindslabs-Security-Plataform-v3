package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.stereotype.Service;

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
                .map(identity -> {
                    if (identity.getStatus() != com.triminds.security.shared.domain.AccountStatus.ACTIVE || identity.isLocked()) {
                        return Result.<VerifiedIdentity, String>failure("IDENTITY_NOT_AUTHENTICABLE");
                    }
                    if (!passwordEncoder.matches(rawPassword, identity.getPasswordHash())) {
                        return Result.<VerifiedIdentity, String>failure("INVALID_CREDENTIALS");
                    }

                    return Result.<VerifiedIdentity, String>success(new VerifiedIdentity(
                            identity.getId().toString(),
                            identity.getTenantId().toString(),
                            identity.getEmail(),
                            identity.getRoles().stream()
                                    .map(SecurityRole::getAuthority)
                                    .collect(Collectors.toUnmodifiableSet()),
                            !identityRepository.findMfaFactorsByIdentityId(identity.getId()).isEmpty()
                    ));
                })
                .orElseGet(() -> Result.failure("INVALID_CREDENTIALS"));
    }
}
