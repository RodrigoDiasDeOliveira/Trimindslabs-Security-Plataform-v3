package com.triminds.security.auth.domain.port.out;

/**
 * Signs JWS signing input without exposing the private signing key to the domain.
 *
 * Implementations may use an in-process key for tests/non-production or a remote
 * KMS/Vault Transit signing operation in production.
 */
public interface SigningPort {
    String getActiveKeyId();

    byte[] sign(String signingInput);
}
