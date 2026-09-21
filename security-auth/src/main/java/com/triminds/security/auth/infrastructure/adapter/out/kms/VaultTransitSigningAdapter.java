package com.triminds.security.auth.infrastructure.adapter.out.kms;

import com.fasterxml.jackson.databind.JsonNode;
import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import com.triminds.security.auth.domain.port.out.SigningPort;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Production Vault Transit adapter.
 *
 * The private key remains inside Vault Transit. This adapter only retrieves the
 * public key/JWKS material and asks Vault to sign the JWS signing input.
 */
@Component
@Profile("prod")
public class VaultTransitSigningAdapter implements KeyManagementPort, SigningPort {

    private final RestClient client;
    private final String keyName;
    private volatile String activeKeyId;
    private volatile Map<String, PublicKey> publicKeys = Collections.emptyMap();

    public VaultTransitSigningAdapter(
            RestClient.Builder restClientBuilder,
            @Value("${triminds.auth.vault.address}") String vaultAddress,
            @Value("${triminds.auth.vault.token}") String vaultToken,
            @Value("${triminds.auth.vault.transit-key}") String keyName,
            @Value("${triminds.auth.jwt.active-key-id}") String activeKeyId) {
        this.client = restClientBuilder
                .baseUrl(vaultAddress)
                .defaultHeader("X-Vault-Token", vaultToken)
                .build();
        this.keyName = keyName;
        this.activeKeyId = activeKeyId;
        refreshPublicKeys();
    }

    @Override
    public String getActiveKeyId() {
        return activeKeyId;
    }

    @Override
    public PublicKey getPublicKey(String keyId) {
        return publicKeys.get(keyId);
    }

    @Override
    public Map<String, PublicKey> getAllValidPublicKeys() {
        return publicKeys;
    }

    @Override
    public synchronized void rotateKey(String newKeyId) {
        if (newKeyId == null || newKeyId.isBlank()) {
            throw new IllegalArgumentException("New Vault Transit key ID must not be blank");
        }
        if (!publicKeys.containsKey(newKeyId)) {
            refreshPublicKeys();
        }
        if (!publicKeys.containsKey(newKeyId)) {
            throw new IllegalArgumentException("Vault Transit key version is not available: " + newKeyId);
        }
        this.activeKeyId = newKeyId;
    }

    @Override
    public String getJwksJson() {
        StringBuilder jwks = new StringBuilder("{\"keys\":[");
        boolean first = true;
        for (Map.Entry<String, PublicKey> entry : publicKeys.entrySet()) {
            if (!first) jwks.append(',');
            jwks.append(toJwk(entry.getKey(), entry.getValue()));
            first = false;
        }
        return jwks.append("]}").toString();
    }

    @Override
    public byte[] sign(String signingInput) {
        try {
            String encodedInput = Base64.getEncoder()
                    .encodeToString(signingInput.getBytes(StandardCharsets.UTF_8));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("input", encodedInput);
            body.put("hash_algorithm", "sha2-256");
            body.put("key_version", activeKeyVersion());

            JsonNode response = client.post()
                    .uri("/v1/transit/sign/{key}/sha2-256", keyName)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve()
                    .body(JsonNode.class);

            String signature = response == null
                    ? null
                    : response.path("data").path("signature").asText(null);
            if (signature == null || signature.isBlank()) {
                throw new IllegalStateException("Vault Transit returned no signature");
            }
            int separator = signature.lastIndexOf(':');
            if (separator < 0 || separator == signature.length() - 1) {
                throw new IllegalStateException("Unexpected Vault Transit signature format");
            }
            return Base64.getDecoder().decode(signature.substring(separator + 1));
        } catch (Exception e) {
            throw new IllegalStateException("Vault Transit signing failed", e);
        }
    }

    private synchronized void refreshPublicKeys() {
        try {
            JsonNode data = readTransitKeyData();
            Map<String, PublicKey> refreshed = new LinkedHashMap<>();
            JsonNode keys = data.path("keys");
            if (!keys.isObject()) {
                throw new IllegalStateException("Vault Transit key response contains no key versions");
            }
            var fields = keys.fields();
            while (fields.hasNext()) {
                var entry = fields.next();
                String publicKey = entry.getValue().path("public_key").asText(null);
                if (publicKey == null || publicKey.isBlank()) continue;
                refreshed.put(keyName + "-v" + entry.getKey(), parsePemPublicKey(publicKey));
            }
            if (refreshed.isEmpty()) {
                throw new IllegalStateException("Vault Transit returned no public keys");
            }
            this.publicKeys = Collections.unmodifiableMap(refreshed);
        } catch (Exception e) {
            throw new IllegalStateException("Production Vault Transit is unavailable or not configured", e);
        }
    }

    private JsonNode readTransitKeyData() {
        JsonNode response = client.get()
                .uri("/v1/transit/keys/{key}", keyName)
                .retrieve()
                .body(JsonNode.class);
        if (response == null || response.path("data").isMissingNode()) {
            throw new IllegalStateException("Vault Transit returned an invalid key response");
        }
        return response.path("data");
    }

    private int activeKeyVersion() {
        int marker = activeKeyId.lastIndexOf("-v");
        if (marker < 0 || marker + 2 >= activeKeyId.length()) {
            throw new IllegalStateException("Active key ID must end with a Vault Transit version, e.g. key-v1");
        }
        try {
            return Integer.parseInt(activeKeyId.substring(marker + 2));
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Invalid Vault Transit key version: " + activeKeyId, e);
        }
    }

    private PublicKey parsePemPublicKey(String pem) throws Exception {
        String normalized = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(normalized);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private String toJwk(String kid, PublicKey publicKey) {
        try {
            java.security.interfaces.RSAPublicKey rsa = (java.security.interfaces.RSAPublicKey) publicKey;
            String n = Base64.getUrlEncoder().withoutPadding().encodeToString(toUnsigned(rsa.getModulus().toByteArray()));
            String e = Base64.getUrlEncoder().withoutPadding().encodeToString(toUnsigned(rsa.getPublicExponent().toByteArray()));
            return "{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\""
                    + escapeJson(kid) + "\",\"n\":\"" + n + "\",\"e\":\"" + e + "\"}";
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encode Vault public key as JWK", e);
        }
    }

    private byte[] toUnsigned(byte[] value) {
        if (value.length > 1 && value[0] == 0) {
            return java.util.Arrays.copyOfRange(value, 1, value.length);
        }
        return value;
    }

    private String escapeJson(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
