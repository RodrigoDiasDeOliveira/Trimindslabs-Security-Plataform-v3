package com.triminds.security.identity.domain.port.out;

/**
 * Output port for OWASP/NIST-aligned password hashing.
 *
 * The concrete implementation is Argon2id and remains outside the domain.
 */
public interface PasswordEncoderPort {
    String encode(String rawPassword);
    boolean matches(String rawPassword, String encodedHash);
}
