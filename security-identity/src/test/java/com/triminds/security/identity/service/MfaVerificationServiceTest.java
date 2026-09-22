package com.triminds.security.identity.service;

import com.triminds.security.identity.application.service.MfaVerificationService;
import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.model.MfaFactor;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.RedisMfaPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.domain.OrganizationId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;

class MfaVerificationServiceTest {

    private FakeIdentityRepository fakeRepository;
    private FakeRedisMfaAdapter fakeRedisMfa;
    private MfaVerificationService mfaVerificationService;

    private final UserId userId = UserId.of(UUID.randomUUID());
    private final String secretHex = "0123456789abcdef0123456789abcdef";

    @BeforeEach
    void setUp() {
        fakeRepository = new FakeIdentityRepository();
        fakeRedisMfa = new FakeRedisMfaAdapter();
        mfaVerificationService = new MfaVerificationService(fakeRepository, fakeRedisMfa);

        ReflectionTestUtils.setField(mfaVerificationService, "windowStepSeconds", 30L);
        ReflectionTestUtils.setField(mfaVerificationService, "maxAllowedDriftSteps", 1);
        ReflectionTestUtils.setField(mfaVerificationService, "replayCacheTtlSeconds", 90L);
        ReflectionTestUtils.setField(mfaVerificationService, "maxConsecutiveAttempts", 5);
    }

    private String calculateExpectedOtp(String secret, long window) throws Exception {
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
    }

    @Test
    @DisplayName("RFC 6238 TOTP code verifies successfully within valid window")
    void testVerifyTotpSuccess() throws Exception {
        MfaFactor factor = MfaFactor.createTotp(userId, secretHex);
        fakeRepository.saveMfaFactor(factor);

        long currentWindow = Instant.now().getEpochSecond() / 30L;
        String validOtp = calculateExpectedOtp(secretHex, currentWindow);

        Result<Boolean, String> result = mfaVerificationService.verifyTotp(userId, validOtp);

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getValue()).contains(true);
        assertThat(fakeRedisMfa.consumedKeys).isNotEmpty();
        assertThat(fakeRedisMfa.failedAttempts.getOrDefault(userId, 0L)).isZero();
    }

    @Test
    @DisplayName("Anti-replay cache rejects already-consumed OTP in same window (SEC-004)")
    void testRejectReplayAttack() throws Exception {
        MfaFactor factor = MfaFactor.createTotp(userId, secretHex);
        fakeRepository.saveMfaFactor(factor);

        long currentWindow = Instant.now().getEpochSecond() / 30L;
        String validOtp = calculateExpectedOtp(secretHex, currentWindow);

        // First attempt succeeds
        Result<Boolean, String> firstAttempt = mfaVerificationService.verifyTotp(userId, validOtp);
        assertThat(firstAttempt.isSuccess()).isTrue();

        // Immediate replay of same code in same window fails!
        Result<Boolean, String> replayAttempt = mfaVerificationService.verifyTotp(userId, validOtp);
        assertThat(replayAttempt.isSuccess()).isFalse();
        assertThat(replayAttempt.getError()).isPresent();
        assertThat(replayAttempt.getError().get()).contains("Invalid verification code");
    }

    @Test
    @DisplayName("Brute-force lockout blocks user after maximum consecutive failed attempts")
    void testBruteForceLockout() {
        fakeRedisMfa.lockoutUsers.add(userId);

        Result<Boolean, String> result = mfaVerificationService.verifyTotp(userId, "999999");

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getError()).isPresent();
        assertThat(result.getError().get()).contains("LOCKED_OUT");
    }

    @Test
    @DisplayName("Invalid format codes (<6 or >6 digits) are rejected immediately")
    void testInvalidCodeFormat() {
        assertThat(mfaVerificationService.verifyTotp(userId, "123").isSuccess()).isFalse();
        assertThat(mfaVerificationService.verifyTotp(userId, "1234567").isSuccess()).isFalse();
        assertThat(mfaVerificationService.verifyTotp(userId, null).isSuccess()).isFalse();
    }

    // --- Fake Test Doubles for Outbound Ports ---
    // Contract aligned with the recovered V4 IdentityRepositoryPort.

    private static class FakeIdentityRepository implements IdentityRepositoryPort {
        private final Map<UserId, List<MfaFactor>> factors = new ConcurrentHashMap<>();

        @Override
        public Identity save(Identity identity) { return identity; }

        @Override
        public Optional<Identity> findById(UserId id) { return Optional.empty(); }

        @Override
        public List<Identity> findByUsername(String username) { return Collections.emptyList(); }

        @Override
        public Optional<Identity> findByTenantAndUsername(TenantId tenantId, String username) { return Optional.empty(); }

        @Override
        public Optional<Identity> findByTenantAndEmail(TenantId tenantId, String email) { return Optional.empty(); }

        @Override
        public Optional<Identity> findByResetToken(String resetToken) { return Optional.empty(); }

        @Override
        public List<Identity> findAllByTenant(TenantId tenantId) { return Collections.emptyList(); }

        @Override
        public void saveMfaFactor(MfaFactor factor) {
            factors.computeIfAbsent(factor.getIdentityId(), k -> new ArrayList<>()).add(factor);
        }

        @Override
        public List<MfaFactor> findMfaFactorsByIdentityId(UserId identityId) {
            return factors.getOrDefault(identityId, Collections.emptyList());
        }
    }

    private static class FakeRedisMfaAdapter implements RedisMfaPort {
        final Set<String> consumedKeys = Collections.newSetFromMap(new ConcurrentHashMap<>());
        final Map<UserId, Long> failedAttempts = new ConcurrentHashMap<>();
        final Set<UserId> lockoutUsers = Collections.newSetFromMap(new ConcurrentHashMap<>());

        @Override
        public boolean isTokenConsumed(String replayKey) {
            return consumedKeys.contains(replayKey);
        }

        @Override
        public void markTokenConsumed(String replayKey, long ttlSeconds) {
            consumedKeys.add(replayKey);
        }

        @Override
        public long incrementFailedAttempts(UserId identityId, Duration window) {
            return failedAttempts.merge(identityId, 1L, Long::sum);
        }

        @Override
        public void resetFailedAttempts(UserId identityId) {
            failedAttempts.remove(identityId);
        }

        @Override
        public boolean isLockedOut(UserId identityId) {
            return lockoutUsers.contains(identityId) || failedAttempts.getOrDefault(identityId, 0L) >= 5;
        }
    }
}
