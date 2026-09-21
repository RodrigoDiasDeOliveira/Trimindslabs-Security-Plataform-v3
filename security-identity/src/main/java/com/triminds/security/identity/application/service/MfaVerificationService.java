package com.triminds.security.identity.application.service;

import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.identity.domain.port.in.VerifyMfaUseCase;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.RedisMfaPort;
import com.triminds.security.shared.crypto.CryptoUtils;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.UserId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * MFA Verification Service with Anti-Replay Cache and Brute-Force Throttling.
 * Addresses SEC-004 (CWE-307 / CWE-294).
 */
@Service
public class MfaVerificationService implements VerifyMfaUseCase {

    private static final Logger log = LoggerFactory.getLogger(MfaVerificationService.class);

    private final IdentityRepositoryPort identityRepositoryPort;
    private final RedisMfaPort redisMfaPort;

    @Value("${triminds.identity.mfa.totp.window-step-seconds:30}")
    private long windowStepSeconds;

    @Value("${triminds.identity.mfa.totp.max-allowed-drift-steps:1}")
    private int maxAllowedDriftSteps;

    @Value("${triminds.identity.mfa.totp.replay-cache-ttl-seconds:90}")
    private long replayCacheTtlSeconds;

    @Value("${triminds.identity.mfa.totp.max-consecutive-attempts:5}")
    private int maxConsecutiveAttempts;

    public MfaVerificationService(IdentityRepositoryPort identityRepositoryPort, RedisMfaPort redisMfaPort) {
        this.identityRepositoryPort = identityRepositoryPort;
        this.redisMfaPort = redisMfaPort;
    }

    @Override
    @Transactional
    public Result<Boolean, String> verifyTotp(UserId identityId, String code) {
        if (code == null || code.length() != 6) {
            return Result.failure("Invalid OTP format: Must be exactly 6 digits");
        }

        // 1. Check if identity is currently locked out due to brute-force attempts
        if (redisMfaPort.isLockedOut(identityId)) {
            log.warn("MFA verification rejected: User {} is temporarily locked out", identityId);
            return Result.failure("LOCKED_OUT: Too many failed MFA attempts. Please try again in 15 minutes");
        }

        List<MfaFactor> factors = identityRepositoryPort.findMfaFactorsByIdentityId(identityId);
        MfaFactor totpFactor = factors.stream()
                .filter(f -> "TOTP".equalsIgnoreCase(f.getFactorType()) && "ACTIVE".equalsIgnoreCase(f.getStatus()))
                .findFirst()
                .orElse(null);

        if (totpFactor == null) {
            return Result.failure("No active TOTP factor enrolled for identity " + identityId);
        }

        long currentWindow = Instant.now().getEpochSecond() / windowStepSeconds;

        // 2. Check for Replay Attack across allowed drift windows
        boolean matched = false;
        long matchedWindow = -1;

        for (int drift = -maxAllowedDriftSteps; drift <= maxAllowedDriftSteps; drift++) {
            long windowToCheck = currentWindow + drift;
            String replayKey = "mfa:consumed:" + identityId + ":" + windowToCheck;

            if (redisMfaPort.isTokenConsumed(replayKey)) {
                log.warn("Replay attack detected for Identity {} on window {}", identityId, windowToCheck);
                continue;
            }

            String expectedOtp = generateTotpCode(totpFactor.getSecretEncrypted(), windowToCheck);
            if (CryptoUtils.constantTimeEquals(expectedOtp, code)) {
                matched = true;
                matchedWindow = windowToCheck;
                break;
            }
        }

        if (matched) {
            // 3. Mark token window as consumed in Redis with TTL to eliminate replay attacks
            String replayKey = "mfa:consumed:" + identityId + ":" + matchedWindow;
            redisMfaPort.markTokenConsumed(replayKey, replayCacheTtlSeconds);
            redisMfaPort.resetFailedAttempts(identityId);

            totpFactor.setLastUsedAt(Instant.now());
            identityRepositoryPort.saveMfaFactor(totpFactor);
            log.info("TOTP verification succeeded for Identity {}", identityId);
            return Result.success(true);
        } else {
            long failedCount = redisMfaPort.incrementFailedAttempts(identityId, Duration.ofMinutes(15));
            log.warn("Failed MFA attempt ({}/{}) for Identity {}", failedCount, maxConsecutiveAttempts, identityId);
            return Result.failure("Invalid verification code");
        }
    }

    @Override
    @Transactional
    public Result<String, String> enrollTotp(UserId identityId) {
        String secret = CryptoUtils.generateSecureHex(16);
        MfaFactor factor = MfaFactor.createTotp(identityId, secret);
        identityRepositoryPort.saveMfaFactor(factor);
        log.info("Enrolled new TOTP factor for Identity {}", identityId);
        return Result.success(secret);
    }

    private String generateTotpCode(String secret, long window) {
        try {
            byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
            SecretKeySpec signKey = new SecretKeySpec(keyBytes, "HmacSHA1");
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(signKey);

            byte[] timeBytes = ByteBuffer.allocate(8).putLong(window).array();
            byte[] hash = mac.doFinal(timeBytes);

            int offset = hash[hash.length - 1] & 0xf;
            int binary = ((hash[offset] & 0x7f) << 24) |
                    ((hash[offset + 1] & 0xff) << 16) |
                    ((hash[offset + 2] & 0xff) << 8) |
                    (hash[offset + 3] & 0xff);

            int otp = binary % 1_000_000;
            return String.format("%06d", otp);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to calculate TOTP code", e);
        }
    }
}
