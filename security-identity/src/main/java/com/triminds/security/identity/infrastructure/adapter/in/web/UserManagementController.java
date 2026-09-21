package com.triminds.security.identity.infrastructure.adapter.in.web;

import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.UserManagementUseCase;
import com.triminds.security.shared.domain.AccountStatus;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityContext;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/identity/users")
public class UserManagementController {

    private final UserManagementUseCase userManagement;

    public UserManagementController(UserManagementUseCase userManagement) {
        this.userManagement = userManagement;
    }

    public record CreateUserRequest(
            String fullName,
            @NotBlank String username,
            @Email @NotBlank String email,
            @NotBlank String password,
            Set<String> roles
    ) {}

    public record ProfileRequest(String fullName, @Email String email) {}
    public record StatusRequest(AccountStatus status) {}
    public record RolesRequest(Set<String> roles) {}
    public record PasswordRequest(String currentPassword, @NotBlank String newPassword) {}

    @GetMapping
    public ResponseEntity<?> list(@AuthenticationPrincipal Jwt jwt) {
        TenantId tenant = tenantFrom(jwt);
        Result<List<Identity>, String> result = userManagement.listIdentities(tenant, securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(result.getValue().orElseThrow().stream().map(this::view).toList())
                : error(result.getError().orElse("LIST_FAILED"));
    }

    @GetMapping("/{userId}")
    public ResponseEntity<?> get(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId) {
        Result<Identity, String> result = userManagement.getIdentity(
                tenantFrom(jwt), UserId.of(userId), securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("GET_FAILED"));
    }

    @PostMapping
    public ResponseEntity<?> create(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody CreateUserRequest req) {
        Set<SecurityRole> roles = req.roles() == null ? Set.of(SecurityRole.STANDARD_USER)
                : req.roles().stream().map(SecurityRole::fromString).collect(Collectors.toSet());

        Result<Identity, String> result = userManagement.createUser(
                tenantFrom(jwt), req.fullName(), req.username(), req.email(), req.password(), roles, securityContext(jwt));
        return result.isSuccess()
                ? ResponseEntity.status(HttpStatus.CREATED).body(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("CREATE_FAILED"));
    }

    @PatchMapping("/{userId}")
    public ResponseEntity<?> updateProfile(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId,
                                           @RequestBody ProfileRequest req) {
        Result<Identity, String> result = userManagement.updateProfile(
                tenantFrom(jwt), UserId.of(userId), req.fullName(), req.email(), securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("UPDATE_FAILED"));
    }

    @PatchMapping("/{userId}/status")
    public ResponseEntity<?> updateStatus(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId,
                                          @RequestBody StatusRequest req) {
        Result<Identity, String> result = userManagement.updateStatus(
                tenantFrom(jwt), UserId.of(userId), req.status(), securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("STATUS_UPDATE_FAILED"));
    }

    @PutMapping("/{userId}/roles")
    public ResponseEntity<?> assignRoles(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId,
                                         @RequestBody RolesRequest req) {
        Set<SecurityRole> roles = req.roles() == null ? Set.of(SecurityRole.STANDARD_USER)
                : req.roles().stream().map(SecurityRole::fromString).collect(Collectors.toSet());

        Result<Identity, String> result = userManagement.assignRoles(
                tenantFrom(jwt), UserId.of(userId), roles, securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("ROLE_UPDATE_FAILED"));
    }

    @DeleteMapping("/{userId}/roles/{role}")
    public ResponseEntity<?> removeRole(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId,
                                        @PathVariable String role) {
        Result<Identity, String> result = userManagement.removeRole(
                tenantFrom(jwt), UserId.of(userId), SecurityRole.fromString(role), securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.ok(view(result.getValue().orElseThrow()))
                : error(result.getError().orElse("ROLE_REMOVE_FAILED"));
    }

    @PostMapping("/{userId}/password")
    public ResponseEntity<?> changePassword(@AuthenticationPrincipal Jwt jwt, @PathVariable String userId,
                                            @Valid @RequestBody PasswordRequest req) {
        Result<Void, String> result = userManagement.changePassword(
                tenantFrom(jwt), UserId.of(userId), req.currentPassword(), req.newPassword(), securityContext(jwt));
        return result.isSuccess() ? ResponseEntity.noContent().build()
                : error(result.getError().orElse("PASSWORD_CHANGE_FAILED"));
    }

    private SecurityContext securityContext(Jwt jwt) {
        Set<SecurityRole> roles = rolesFrom(jwt);
        String mfaLevel = jwt.getClaimAsString("mfa_level");
        boolean mfa = mfaLevel != null && !"NONE".equalsIgnoreCase(mfaLevel);
        return SecurityContext.of(
                UserId.of(jwt.getSubject()),
                tenantFrom(jwt),
                roles,
                mfa,
                "unknown");
    }

    private TenantId tenantFrom(Jwt jwt) {
        String tenant = jwt.getClaimAsString("tenant_id");
        if (tenant == null || tenant.isBlank()) throw new IllegalArgumentException("Missing tenant_id claim");
        return TenantId.of(tenant);
    }

    private Set<SecurityRole> rolesFrom(Jwt jwt) {
        Object claim = jwt.getClaims().get("roles");
        if (claim instanceof java.util.Collection<?> values) {
            return values.stream().map(String::valueOf).map(SecurityRole::fromString).collect(Collectors.toSet());
        }
        if (claim != null) return Set.of(SecurityRole.fromString(String.valueOf(claim)));
        return Set.of(SecurityRole.ANONYMOUS);
    }

    private java.util.Map<String, Object> view(Identity identity) {
        return java.util.Map.ofEntries(
                java.util.Map.entry("id", identity.getId().toString()),
                java.util.Map.entry("tenantId", identity.getTenantId().toString()),
                java.util.Map.entry("fullName", identity.getFullName()),
                java.util.Map.entry("username", identity.getUsername()),
                java.util.Map.entry("email", identity.getEmail()),
                java.util.Map.entry("status", identity.getStatus()),
                java.util.Map.entry("roles", identity.getRoles().stream().map(SecurityRole::getAuthority).toList()),
                java.util.Map.entry("failedLoginAttempts", identity.getFailedLoginAttempts()),
                java.util.Map.entry("lockedUntil", identity.getLockedUntil() == null ? "" : identity.getLockedUntil().toString()),
                java.util.Map.entry("createdAt", identity.getCreatedAt().toString()),
                java.util.Map.entry("updatedAt", identity.getUpdatedAt().toString()));
    }

    private ResponseEntity<java.util.Map<String, String>> error(String error) {
        HttpStatus status = switch (error) {
            case "FORBIDDEN", "ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY" -> HttpStatus.FORBIDDEN;
            case "IDENTITY_NOT_FOUND" -> HttpStatus.NOT_FOUND;
            case "USERNAME_ALREADY_EXISTS", "EMAIL_ALREADY_EXISTS", "INVALID_ROLE" -> HttpStatus.CONFLICT;
            default -> HttpStatus.BAD_REQUEST;
        };
        return ResponseEntity.status(status).body(java.util.Map.of("error", error));
    }
}
