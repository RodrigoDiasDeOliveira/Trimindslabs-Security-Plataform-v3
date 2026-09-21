package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import com.triminds.security.identity.domain.port.out.OrganizationRepositoryPort;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class PostgresOrganizationRepositoryAdapter implements OrganizationRepositoryPort {
    private final JdbcTemplate jdbc;

    public PostgresOrganizationRepositoryAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public UUID createOrganization(String organizationKey, String displayName) {
        UUID id = UUID.randomUUID();
        try {
            jdbc.update(
                    "INSERT INTO organizations(id, organization_key, display_name) VALUES(?,?,?)",
                    id, organizationKey, displayName);
            return id;
        } catch (DataIntegrityViolationException ex) {
            throw new OrganizationProvisioningConflictException("ORGANIZATION_ALREADY_EXISTS");
        }
    }

    public static class OrganizationProvisioningConflictException extends RuntimeException {
        public OrganizationProvisioningConflictException(String message) {
            super(message);
        }
    }
}
