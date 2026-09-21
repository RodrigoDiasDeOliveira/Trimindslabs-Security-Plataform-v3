package com.triminds.security.auth.infrastructure.adapter.out.kms;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import com.triminds.security.auth.domain.port.out.SigningPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory / dev KMS adapter providing asymmetric RSA key management and signing.
 * Active for default profiles when remote HashiCorp Vault is not active.
 */
@Component
@Profile("!prod")
public class VaultKmsAdapter implements KeyManagementPort, SigningPort {

    private static final Logger log = LoggerFactory.getLogger(VaultKmsAdapter.class);

    private final Map<String, RSAKey> keyStore = new ConcurrentHashMap<>();
    private volatile String activeKeyId;

    public VaultKmsAdapter(@Value("${triminds.auth.jwt.active-key-id:triminds-key-2026-01}") String activeKeyId) {
        this.activeKeyId = activeKeyId;
        bootstrapInitialKey(activeKeyId);
    }

    private synchronized void bootstrapInitialKey(String keyId) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();

            RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) kp.getPublic())
                    .privateKey((RSAPrivateKey) kp.getPrivate())
                    .keyID(keyId)
                    .algorithm(JWSAlgorithm.RS256)
                    .build();

            keyStore.put(keyId, rsaKey);
            log.info("Initialized secure RSA asymmetric key pair for JWKS ID: {}", keyId);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize cryptographic key manager", e);
        }
    }

    @Override
    public String getActiveKeyId() {
        return activeKeyId;
    }

    public PrivateKey getActivePrivateKey() {
        RSAKey rsaKey = keyStore.get(activeKeyId);
        if (rsaKey == null) {
            throw new IllegalStateException("Active key ID " + activeKeyId + " not found in key store");
        }
        try {
            return rsaKey.toPrivateKey();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to extract private key", e);
        }
    }

    @Override
    public PublicKey getPublicKey(String keyId) {
        RSAKey rsaKey = keyStore.get(keyId);
        if (rsaKey == null) {
            return null;
        }
        try {
            return rsaKey.toPublicKey();
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public Map<String, PublicKey> getAllValidPublicKeys() {
        Map<String, PublicKey> map = new ConcurrentHashMap<>();
        keyStore.forEach((kid, rsaKey) -> {
            try {
                map.put(kid, rsaKey.toPublicKey());
            } catch (Exception ignored) {}
        });
        return Collections.unmodifiableMap(map);
    }

    @Override
    public synchronized void rotateKey(String newKeyId) {
        bootstrapInitialKey(newKeyId);
        this.activeKeyId = newKeyId;
        log.info("Rotated active KMS key ID to: {}", newKeyId);
    }

    @Override
    public String getJwksJson() {
        List<JWK> publicJwks = keyStore.values().stream()
                .map(RSAKey::toPublicJWK)
                .map(k -> (JWK) k)
                .toList();
        JWKSet jwkSet = new JWKSet(publicJwks);
        return jwkSet.toString(true);
    }

    @Override
    public byte[] sign(String signingInput) {
        try {
            JWSSigner signer = new RSASSASigner(getActivePrivateKey());
            return signer.sign(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(getActiveKeyId())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    signingInput.getBytes(StandardCharsets.US_ASCII)
            ).decode();
        } catch (Exception e) {
            throw new IllegalStateException("Asymmetric RS256 token signing failed", e);
        }
    }
}
