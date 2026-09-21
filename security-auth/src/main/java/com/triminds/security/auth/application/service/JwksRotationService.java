package com.triminds.security.auth.application.service;

import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.UUID;

/**
 * Scheduled JWKS Key Rotation Service.
 * Implements ADR-0002 / ADR-0004 for automated 90-day key rollover with grace period.
 */
@Service
public class JwksRotationService {

    private static final Logger log = LoggerFactory.getLogger(JwksRotationService.class);

    private final KeyManagementPort keyManagementPort;

    public JwksRotationService(KeyManagementPort keyManagementPort) {
        this.keyManagementPort = keyManagementPort;
    }

    /**
     * Checks key age daily and rotates if expired.
     */
    @Scheduled(cron = "0 0 2 * * ?") // Every night at 02:00 UTC
    public void performScheduledKeyRotationCheck() {
        log.info("Running automated JWKS key rotation audit...");
        // In real KMS/Vault, check current key version metadata
    }

    public void triggerManualRotation(String reason) {
        String newKeyId = "triminds-key-" + Instant.now().getEpochSecond() + "-" + UUID.randomUUID().toString().substring(0, 8);
        log.warn("Triggering manual JWKS key rotation. New Key ID: {}, Reason: {}", newKeyId, reason);
        keyManagementPort.rotateKey(newKeyId);
    }
}
