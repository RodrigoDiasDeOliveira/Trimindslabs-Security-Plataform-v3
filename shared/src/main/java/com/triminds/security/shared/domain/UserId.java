package com.triminds.security.shared.domain;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

/**
 * Strongly typed Immutable User Identity.
 */
public record UserId(UUID value) implements Serializable {
    public UserId {
        Objects.requireNonNull(value, "User ID value cannot be null");
    }

    public static UserId of(UUID uuid) {
        return new UserId(uuid);
    }

    public static UserId of(String uuidStr) {
        return new UserId(UUID.fromString(uuidStr));
    }

    public static UserId random() {
        return new UserId(UUID.randomUUID());
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
