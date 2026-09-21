package com.triminds.security.auth.domain.port.out;

import java.security.PublicKey;
import java.util.Map;

public interface KeyManagementPort {
    String getActiveKeyId();
    PublicKey getPublicKey(String keyId);
    Map<String, PublicKey> getAllValidPublicKeys();
    void rotateKey(String newKeyId);
    String getJwksJson();
}
