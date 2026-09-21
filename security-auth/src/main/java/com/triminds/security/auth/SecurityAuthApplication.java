package com.triminds.security.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Triminds Security Authorization Server Application.
 */
@SpringBootApplication
@EnableScheduling
public class SecurityAuthApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityAuthApplication.class, args);
    }
}
