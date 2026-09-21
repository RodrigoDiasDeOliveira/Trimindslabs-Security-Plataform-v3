package com.triminds.security.shared.domain;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Standard enterprise role hierarchy for Zero Trust policy enforcement.
 */
public enum SecurityRole {
    SUPER_ADMIN("ROLE_SUPER_ADMIN", 100),
    SECURITY_ADMIN("ROLE_SECURITY_ADMIN", 80),
    TENANT_ADMIN("ROLE_TENANT_ADMIN", 60),
    SECURITY_ANALYST("ROLE_SECURITY_ANALYST", 40),
    AUDITOR("ROLE_AUDITOR", 30),
    SERVICE_ACCOUNT("ROLE_SERVICE_ACCOUNT", 20),
    STANDARD_USER("ROLE_STANDARD_USER", 10),
    ANONYMOUS("ROLE_ANONYMOUS", 0);

    private final String authority;
    private final int precedence;

    SecurityRole(String authority, int precedence) {
        this.authority = authority;
        this.precedence = precedence;
    }

    public String getAuthority() {
        return authority;
    }

    public int getPrecedence() {
        return precedence;
    }

    public static SecurityRole fromString(String role) {
        if (role == null) return ANONYMOUS;
        String clean = role.toUpperCase().replace("ROLE_", "");
        try {
            return SecurityRole.valueOf(clean);
        } catch (IllegalArgumentException e) {
            return ANONYMOUS;
        }
    }

    public static Set<SecurityRole> fromAuthorities(Set<String> authorities) {
        if (authorities == null || authorities.isEmpty()) return Set.of(ANONYMOUS);
        return authorities.stream()
                .map(SecurityRole::fromString)
                .collect(Collectors.toUnmodifiableSet());
    }
}
