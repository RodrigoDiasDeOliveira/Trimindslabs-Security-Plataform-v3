package com.triminds.security.shared.domain;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

/**
 * Strongly typed Immutable Tenant Identifier.
 */
public record TenantId(UUID value) implements Serializable {
    public TenantId {
        Objects.requireNonNull(value, "Tenant ID value cannot be null");
    }

    public static TenantId of(UUID uuid) {
        return new TenantId(uuid);
    }

    public static TenantId of(String uuidStr) {
        return new TenantId(UUID.fromString(uuidStr));
    }

    public static TenantId random() {
        return new TenantId(UUID.randomUUID());
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
