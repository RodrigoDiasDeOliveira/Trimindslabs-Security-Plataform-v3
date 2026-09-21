package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.RegisterIdentityUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;

/**
 * Identity lifecycle management service.
 */
@Service
public class IdentityService implements RegisterIdentityUseCase {

    private static final Logger log = LoggerFactory.getLogger(IdentityService.class);

    private final IdentityRepositoryPort identityRepositoryPort;
    private final PasswordEncoderPort passwordEncoderPort;

    public IdentityService(IdentityRepositoryPort identityRepositoryPort, PasswordEncoderPort passwordEncoderPort) {
        this.identityRepositoryPort = identityRepositoryPort;
        this.passwordEncoderPort = passwordEncoderPort;
    }

    @Override
    @Transactional
    public Result<Identity, String> register(TenantId tenantId, String username, String email, String rawPassword, Set<SecurityRole> roles) {
        if (identityRepositoryPort.findByTenantAndUsername(tenantId, username).isPresent()) {
            return Result.failure("Username '" + username + "' is already registered for tenant " + tenantId);
        }
        if (identityRepositoryPort.findByTenantAndEmail(tenantId, email).isPresent()) {
            return Result.failure("Email '" + email + "' is already in use for tenant " + tenantId);
        }

        String encodedHash = passwordEncoderPort.encode(rawPassword);
        Identity identity = Identity.create(tenantId, username, email, encodedHash, roles);
        Identity saved = identityRepositoryPort.save(identity);

        log.info("Registered new identity {} for tenant {}", saved.getId(), tenantId);
        return Result.success(saved);
    }
}
