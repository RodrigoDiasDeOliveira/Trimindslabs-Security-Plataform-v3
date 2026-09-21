package com.triminds.security.shared.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Enterprise Cryptographic Utility routines: SHA-256 monotonic hashing, constant-time verification, and SecureRandom.
 */
public final class CryptoUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoUtils() {
    }

    /**
     * Computes SHA-256 hash formatted as lowercase 64-character hexadecimal string.
     * Throws IllegalArgumentException if input is null.
     */
    public static String sha256(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Input string cannot be null for SHA-256 computation");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available in current JVM", e);
        }
    }

    /**
     * Computes SHA-256 hash of raw bytes formatted as lowercase 64-character hexadecimal string.
     */
    public static String sha256(byte[] input) {
        if (input == null) {
            throw new IllegalArgumentException("Input bytes cannot be null for SHA-256 computation");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input);
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available in current JVM", e);
        }
    }

    /**
     * Performs a constant-time comparison to prevent side-channel timing attacks (CWE-208).
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return a == b;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Performs a constant-time comparison of byte arrays.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return a == b;
        }
        return MessageDigest.isEqual(a, b);
    }

    /**
     * Generates a cryptographically secure random byte array of specified length.
     */
    public static byte[] generateSecureBytes(int length) {
        byte[] bytes = new byte[length];
        SECURE_RANDOM.nextBytes(bytes);
        return bytes;
    }

    /**
     * Generates a cryptographically secure hex token.
     */
    public static String generateSecureHex(int length) {
        return HexFormat.of().formatHex(generateSecureBytes(length));
    }
}
