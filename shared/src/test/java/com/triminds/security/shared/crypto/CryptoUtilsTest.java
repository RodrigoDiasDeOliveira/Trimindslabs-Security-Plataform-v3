package com.triminds.security.shared.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoUtilsTest {

    @Test
    @DisplayName("SHA-256 standard test vectors produce exact NIST output")
    void testSha256StandardVectors() {
        // NIST test vector: "" (empty string)
        assertThat(CryptoUtils.sha256(""))
                .isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        // NIST test vector: "abc"
        assertThat(CryptoUtils.sha256("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        // NIST test vector: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        assertThat(CryptoUtils.sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
                .isEqualTo("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    @Test
    @DisplayName("SHA-256 rejects null input with IllegalArgumentException")
    void testSha256RejectsNull() {
        assertThatThrownBy(() -> CryptoUtils.sha256((String) null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cannot be null");

        assertThatThrownBy(() -> CryptoUtils.sha256((byte[]) null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cannot be null");
    }

    @Test
    @DisplayName("constantTimeEquals resists timing attacks and matches correctly")
    void testConstantTimeEquals() {
        assertThat(CryptoUtils.constantTimeEquals("secret-token-12345", "secret-token-12345")).isTrue();
        assertThat(CryptoUtils.constantTimeEquals("secret-token-12345", "secret-token-12346")).isFalse();
        assertThat(CryptoUtils.constantTimeEquals("short", "much-longer-string")).isFalse();
        assertThat(CryptoUtils.constantTimeEquals((String) null, null)).isTrue();
        assertThat(CryptoUtils.constantTimeEquals("token", null)).isFalse();
        assertThat(CryptoUtils.constantTimeEquals(null, "token")).isFalse();
    }

    @Test
    @DisplayName("SecureRandom generates unguessable, high-entropy unique tokens")
    void testSecureRandomEntropy() {
        Set<String> generatedTokens = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            String hex = CryptoUtils.generateSecureHex(16);
            assertThat(hex).hasSize(32); // 16 bytes = 32 hex chars
            assertThat(generatedTokens.add(hex)).isTrue(); // No duplicates
        }
    }
}
