package com.triminds.security.identity.infrastructure.adapter.out.crypto;

import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import de.mkammerer.argon2.Argon2;
import de.mkammerer.argon2.Argon2Factory;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;

/**
 * Argon2id password encoder recovered from the V2 identity architecture.
 * Password material is handled as a char array and wiped after use.
 */
@Component
public class Argon2idPasswordEncoderAdapter implements PasswordEncoderPort {

    private static final int ITERATIONS = 3;
    private static final int MEMORY_KIB = 65536;
    private static final int PARALLELISM = 2;
    private final int iterations;
    private final int memoryKib;
    private final int parallelism;

    public Argon2idPasswordEncoderAdapter() {
        this(ITERATIONS, MEMORY_KIB, PARALLELISM);
    }

    /** Lightweight constructor retained for fast unit tests. */
    public Argon2idPasswordEncoderAdapter(int iterations, int memoryKib, int parallelism, int saltLength, int hashLength) {
        this(iterations, memoryKib, parallelism);
    }

    private Argon2idPasswordEncoderAdapter(int iterations, int memoryKib, int parallelism) {
        this.iterations = iterations;
        this.memoryKib = memoryKib;
        this.parallelism = parallelism;
    }

    @Override
    public String encode(String rawPassword) {
        if (rawPassword == null || rawPassword.isBlank()) {
            throw new IllegalArgumentException("rawPassword is required");
        }

        char[] password = rawPassword.toCharArray();
        Argon2 argon2 = Argon2Factory.create(Argon2Factory.Argon2Types.ARGON2id);
        try {
            return argon2.hash(iterations, memoryKib, parallelism, password);
        } finally {
            argon2.wipeArray(password);
        }
    }

    @Override
    public boolean matches(String rawPassword, String encodedHash) {
        if (rawPassword == null || encodedHash == null || encodedHash.isBlank()) {
            return false;
        }

        char[] password = rawPassword.toCharArray();
        Argon2 argon2 = Argon2Factory.create(Argon2Factory.Argon2Types.ARGON2id);
        try {
            return argon2.verify(encodedHash, password);
        } finally {
            argon2.wipeArray(password);
        }
    }
}
