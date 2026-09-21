package com.triminds.security.audit;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Triminds Immutable SHA-256 Cryptographic Audit Service.
 */
@SpringBootApplication
public class SecurityAuditApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityAuditApplication.class, args);
    }
}
