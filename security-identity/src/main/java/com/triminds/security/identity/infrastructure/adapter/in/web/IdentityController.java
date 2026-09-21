package com.triminds.security.identity.infrastructure.adapter.in.web;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.RegisterIdentityUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Identity API Controller.
 *
 * Tenant and caller identity are derived from the validated JWT. The request
 * cannot select its own tenant or caller identity.
 */
@RestController
@RequestMapping("/api/v1/identity")
public class IdentityController {

    private final RegisterIdentityUseCase registerIdentityUseCase;

    public IdentityController(RegisterIdentityUseCase registerIdentityUseCase) {
        this.registerIdentityUseCase = registerIdentityUseCase;
    }

    public record RegisterRequest(
            @NotBlank String username,
            @Email String email,
            @NotBlank String password,
            Set<String> roles
    ) {}

    @PostMapping("/register")
    public ResponseEntity<?> register(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody RegisterRequest req) {

        Set<SecurityRole> callerRoles = rolesFrom(jwt);
        SecurityRole highestCallerRole = highestRole(callerRoles);

        if (highestCallerRole.getPrecedence() < SecurityRole.TENANT_ADMIN.getPrecedence()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "INSUFFICIENT_PRIVILEGE"));
        }

        TenantId callerTenant = tenantFrom(jwt);
        Set<SecurityRole> requestedRoles = req.roles() == null || req.roles().isEmpty()
                ? Set.of(SecurityRole.STANDARD_USER)
                : req.roles().stream().map(SecurityRole::fromString).collect(Collectors.toSet());

        if (requestedRoles.contains(SecurityRole.ANONYMOUS)) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "INVALID_ROLE"));
        }

        int callerPrecedence = highestCallerRole.getPrecedence();
        boolean canGrantRequestedRoles = requestedRoles.stream()
                .allMatch(role -> role.getPrecedence() <= callerPrecedence);

        if (!canGrantRequestedRoles) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY"));
        }

        Result<Identity, String> result = registerIdentityUseCase.register(
                callerTenant,
                req.username(),
                req.email(),
                req.password(),
                requestedRoles
        );

        if (result.isSuccess()) {
            Identity identity = result.getValue().orElseThrow();
            return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                    "id", identity.getId().toString(),
                    "tenantId", identity.getTenantId().toString(),
                    "username", identity.getUsername(),
                    "email", identity.getEmail(),
                    "status", identity.getStatus()
            ));
        }

        return ResponseEntity.badRequest()
                .body(Map.of("error", result.getError().orElse("Registration failed")));
    }

    private static TenantId tenantFrom(Jwt jwt) {
        String tenantId = jwt.getClaimAsString("tenant_id");
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("Authenticated token has no tenant_id claim");
        }
        return TenantId.of(tenantId);
    }

    private static Set<SecurityRole> rolesFrom(Jwt jwt) {
        Object roles = jwt.getClaims().get("roles");
        if (roles instanceof Set<?> values) {
            return values.stream().map(String::valueOf).map(SecurityRole::fromString).collect(Collectors.toSet());
        }
        if (roles instanceof java.util.Collection<?> values) {
            return values.stream().map(String::valueOf).map(SecurityRole::fromString).collect(Collectors.toSet());
        }
        if (roles != null) {
            return Set.of(SecurityRole.fromString(String.valueOf(roles)));
        }
        return Set.of(SecurityRole.ANONYMOUS);
    }

    private static SecurityRole highestRole(Set<SecurityRole> roles) {
        return roles.stream()
                .max(java.util.Comparator.comparingInt(SecurityRole::getPrecedence))
                .orElse(SecurityRole.ANONYMOUS);
    }
}
