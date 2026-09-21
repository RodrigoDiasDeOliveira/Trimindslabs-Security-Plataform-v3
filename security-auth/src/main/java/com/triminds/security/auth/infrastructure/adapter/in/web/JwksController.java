package com.triminds.security.auth.infrastructure.adapter.in.web;

import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Standard OIDC / OAuth2 JWKS Discovery Controller.
 * Serves public keys used across microservices and edge gateway.
 */
@RestController
public class JwksController {

    private final KeyManagementPort keyManagementPort;

    public JwksController(KeyManagementPort keyManagementPort) {
        this.keyManagementPort = keyManagementPort;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> getJwks() {
        String jwksJson = keyManagementPort.getJwksJson();
        return ResponseEntity.ok()
                .header("Cache-Control", "public, max-age=900") // 15-minute public cache
                .body(jwksJson);
    }
}
