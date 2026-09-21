package com.triminds.security.identity.crypto;

import com.triminds.security.identity.infrastructure.adapter.out.crypto.Argon2idPasswordEncoderAdapter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Argon2idPasswordEncoderAdapterTest {

    private Argon2idPasswordEncoderAdapter encoder;

    @BeforeEach
    void setUp() {
        // Use lightweight memory/iteration settings for fast unit testing
        encoder = new Argon2idPasswordEncoderAdapter(2, 4096, 1, 16, 32);
    }

    @Test
    @DisplayName("Argon2id produces valid hash and verifies correct password")
    void testEncodeAndMatchSuccess() {
        String password = "CorrectHorseBatteryStaple@2026";
        String hash = encoder.encode(password);

        assertThat(hash).isNotNull();
        assertThat(hash).startsWith("$argon2id$");
        assertThat(encoder.matches(password, hash)).isTrue();
    }

    @Test
    @DisplayName("Argon2id rejects incorrect password")
    void testRejectWrongPassword() {
        String hash = encoder.encode("ValidSecret@123");
        assertThat(encoder.matches("WrongSecret@123", hash)).isFalse();
    }

    @Test
    @DisplayName("Argon2id generates unique salts for identical passwords")
    void testUniqueSalts() {
        String password = "SamePassword123!";
        String hash1 = encoder.encode(password);
        String hash2 = encoder.encode(password);

        assertThat(hash1).isNotEqualTo(hash2);
        assertThat(encoder.matches(password, hash1)).isTrue();
        assertThat(encoder.matches(password, hash2)).isTrue();
    }

    @Test
    @DisplayName("Argon2id handles null inputs safely")
    void testNullSafety() {
        assertThatThrownBy(() -> encoder.encode(null)).isInstanceOf(IllegalArgumentException.class);
        assertThat(encoder.matches(null, "$argon2id$... ")).isFalse();
        assertThat(encoder.matches("password", null)).isFalse();
    }
}
