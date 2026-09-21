package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import com.triminds.security.identity.domain.port.out.TenantRepositoryPort;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class PostgresTenantRepositoryAdapter implements TenantRepositoryPort {

    private final JdbcTemplate jdbc;

    public PostgresTenantRepositoryAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public UUID createTenant(UUID organizationId, String tenantKey, String tenantName) {
        UUID id = UUID.randomUUID();
        try {
            jdbc.update(
                    "INSERT INTO tenants(id, organization_id, tenant_key, display_name) VALUES(?,?,?,?)",
                    id, organizationId, tenantKey, tenantName);
            return id;
        } catch (DataIntegrityViolationException ex) {
            throw new TenantProvisioningConflictException("TENANT_ALREADY_EXISTS");
        }
    }

    public static class TenantProvisioningConflictException extends RuntimeException {
        public TenantProvisioningConflictException(String message) {
            super(message);
        }
    }
}
