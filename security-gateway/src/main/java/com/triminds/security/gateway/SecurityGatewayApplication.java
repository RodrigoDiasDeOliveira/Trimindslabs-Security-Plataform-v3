package com.triminds.security.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Triminds Reactive Security Gateway Entrypoint.
 */
@SpringBootApplication
public class SecurityGatewayApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityGatewayApplication.class, args);
    }
}
