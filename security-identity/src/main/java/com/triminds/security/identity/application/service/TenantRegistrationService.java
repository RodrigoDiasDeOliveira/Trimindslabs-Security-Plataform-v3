package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.RegisterTenantUseCase;
import com.triminds.security.identity.domain.port.out.TenantRepositoryPort;
import com.triminds.security.identity.domain.port.out.OrganizationRepositoryPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.text.Normalizer;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Service
public class TenantRegistrationService implements RegisterTenantUseCase {

    private final TenantRepositoryPort tenantRepository;
    private final OrganizationRepositoryPort organizationRepository;
    private final IdentityService identityService;
    private final boolean enabled;

    public TenantRegistrationService(
            TenantRepositoryPort tenantRepository,
            OrganizationRepositoryPort organizationRepository,
            IdentityService identityService,
            @Value("${triminds.identity.registration.enabled:false}") boolean enabled) {
        this.tenantRepository = tenantRepository;
        this.organizationRepository = organizationRepository;
        this.identityService = identityService;
        this.enabled = enabled;
    }

    @Override
    @Transactional
    public Result<RegistrationResult, String> register(
            String tenantName,
            String fullName,
            String username,
            String email,
            String rawPassword
    ) {
        if (!enabled) {
            return Result.failure("REGISTRATION_DISABLED");
        }

        String normalizedTenantName = tenantName == null ? "" : tenantName.trim();
        String normalizedFullName = fullName == null ? "" : fullName.trim();
        String normalizedUsername = username == null ? "" : username.trim();
        String normalizedEmail = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);

        if (normalizedTenantName.isBlank() || normalizedTenantName.length() > 200) {
            return Result.failure("INVALID_TENANT_NAME");
        }
        if (normalizedFullName.isBlank() || normalizedFullName.length() > 200) {
            return Result.failure("INVALID_FULL_NAME");
        }
        if (!normalizedUsername.matches("[A-Za-z0-9._-]{3,100}")) {
            return Result.failure("INVALID_USERNAME");
        }
        if (!normalizedEmail.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")) {
            return Result.failure("INVALID_EMAIL");
        }
        if (rawPassword == null || rawPassword.length() < 12) {
            return Result.failure("WEAK_PASSWORD");
        }

        String tenantKey = createTenantKey(normalizedTenantName);
        UUID organizationId;
        UUID tenantId;
        try {
            String organizationKey = createOrganizationKey(normalizedTenantName);
            organizationId = organizationRepository.createOrganization(organizationKey, normalizedTenantName);
            tenantId = tenantRepository.createTenant(organizationId, tenantKey, normalizedTenantName);
        } catch (RuntimeException ex) {
            return Result.failure("TENANT_REGISTRATION_FAILED");
        }

        Result<Identity, String> identityResult = identityService.register(
                TenantId.of(tenantId.toString()),
                normalizedUsername,
                normalizedEmail,
                rawPassword,
                Set.of(SecurityRole.TENANT_ADMIN)
        );

        if (identityResult.isFailure()) {
            throw new IllegalStateException(
                    identityResult.getError().orElse("IDENTITY_REGISTRATION_FAILED")
            );
        }

        return Result.success(new RegistrationResult(tenantId, identityResult.getValue().orElseThrow()));
    }

    private String createOrganizationKey(String organizationName) {
        String slug = Normalizer.normalize(organizationName, Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-|-$", "");
        if (slug.isBlank()) slug = "organization";
        return slug.substring(0, Math.min(slug.length(), 82))
                + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private String createTenantKey(String tenantName) {
        String slug = Normalizer.normalize(tenantName, Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-|-$", "");

        if (slug.isBlank()) {
            slug = "tenant";
        }
        return slug.substring(0, Math.min(slug.length(), 82))
                + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}
