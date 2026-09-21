package com.triminds.security.shared.domain;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

/** Strongly typed immutable Organization identifier. */
public record OrganizationId(UUID value) implements Serializable {
    public OrganizationId {
        Objects.requireNonNull(value, "Organization ID value cannot be null");
    }

    public static OrganizationId of(UUID uuid) { return new OrganizationId(uuid); }
    public static OrganizationId of(String uuidStr) { return new OrganizationId(UUID.fromString(uuidStr)); }
    public static OrganizationId random() { return new OrganizationId(UUID.randomUUID()); }

    @Override
    public String toString() { return value.toString(); }
}
