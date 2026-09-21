package com.triminds.security.shared.domain;

/**
 * Account operational status for Zero Trust lifecycle enforcement.
 */
public enum AccountStatus {
    ACTIVE,
    DISABLED,
    LOCKED;

    public boolean canAuthenticate() {
        return this == ACTIVE;
    }
}
