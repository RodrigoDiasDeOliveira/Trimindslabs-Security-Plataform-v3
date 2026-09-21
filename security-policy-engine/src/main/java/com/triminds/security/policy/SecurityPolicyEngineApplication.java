package com.triminds.security.policy;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Triminds Policy Engine Application (OPA & Rego PBAC).
 */
@SpringBootApplication
public class SecurityPolicyEngineApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityPolicyEngineApplication.class, args);
    }
}
