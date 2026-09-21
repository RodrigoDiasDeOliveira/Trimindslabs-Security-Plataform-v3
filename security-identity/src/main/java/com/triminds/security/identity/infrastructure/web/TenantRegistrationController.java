package com.triminds.security.identity.infrastructure.web;

import com.triminds.security.identity.domain.port.in.RegisterTenantUseCase;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/identity/registration")
public class TenantRegistrationController {

    private final RegisterTenantUseCase registration;

    public TenantRegistrationController(RegisterTenantUseCase registration) {
        this.registration = registration;
    }

    @PostMapping
    public ResponseEntity<?> register(@RequestBody RegistrationRequest request) {
        var result = registration.register(
                request.tenantName(),
                request.fullName(),
                request.username(),
                request.email(),
                request.password()
        );

        if (result.isFailure()) {
            String error = result.getError().orElse("REGISTRATION_FAILED");
            HttpStatus status = error.startsWith("INVALID_") || error.equals("WEAK_PASSWORD")
                    ? HttpStatus.BAD_REQUEST
                    : HttpStatus.CONFLICT;
            return ResponseEntity.status(status).body(Map.of("error", error));
        }

        var value = result.getValue().orElseThrow();
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "tenantId", value.tenantId().toString(),
                "username", value.adminIdentity().getUsername(),
                "status", "ACTIVE"
        ));
    }

    public record RegistrationRequest(
            String tenantName,
            String fullName,
            String username,
            String email,
            String password
    ) {}
}
