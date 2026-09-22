package com.triminds.security.identity.infrastructure.adapter.out.persistence;

import com.triminds.security.identity.domain.port.out.BootstrapRepositoryPort;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

@Component
public class PostgresBootstrapRepositoryAdapter implements BootstrapRepositoryPort {
    private final JdbcTemplate jdbc;

    public PostgresBootstrapRepositoryAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<BootstrapState> lockState() {
        return Optional.ofNullable(jdbc.queryForObject(
                "SELECT consumed_at,tenant_id,admin_identity_id FROM bootstrap_state WHERE id=1 FOR UPDATE",
                (rs, row) -> new BootstrapState(
                        rs.getTimestamp("consumed_at") != null,
                        rs.getObject("tenant_id", UUID.class),
                        rs.getObject("admin_identity_id", UUID.class))));
    }

    @Override
    public boolean hasExistingIdentities() {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM identities)", Boolean.class));
    }

    @Override
    public UUID createTenant(UUID organizationId, String key, String name) {
        UUID id = UUID.randomUUID();
        try {
            jdbc.update(
                    "INSERT INTO tenants(id,organization_id,tenant_key,display_name) VALUES(?,?,?,?)",
                    id, organizationId, key, name);
            return id;
        } catch (DataIntegrityViolationException e) {
            throw new BootstrapConflictException("TENANT_ALREADY_EXISTS");
        }
    }

    @Override
    public void consume(UUID tenantId, UUID adminId) {
        int n = jdbc.update(
                "UPDATE bootstrap_state SET consumed_at=NOW(),tenant_id=?,admin_identity_id=? " +
                "WHERE id=1 AND consumed_at IS NULL",
                tenantId, adminId);
        if (n != 1) {
            throw new BootstrapConflictException("BOOTSTRAP_ALREADY_CONSUMED");
        }
    }

    public static class BootstrapConflictException extends RuntimeException {
        public BootstrapConflictException(String message) {
            super(message);
        }
    }
}
