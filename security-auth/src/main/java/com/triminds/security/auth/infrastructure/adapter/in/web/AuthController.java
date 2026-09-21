package com.triminds.security.auth.infrastructure.adapter.in.web;

import com.triminds.security.auth.domain.model.AuthToken;
import com.triminds.security.auth.domain.port.in.AuthenticateUseCase;
import com.triminds.security.auth.domain.port.in.TokenRevocationUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Collection;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticateUseCase authenticateUseCase;
    private final TokenRevocationUseCase tokenRevocationUseCase;

    public AuthController(AuthenticateUseCase authenticateUseCase, TokenRevocationUseCase tokenRevocationUseCase) {
        this.authenticateUseCase = authenticateUseCase;
        this.tokenRevocationUseCase = tokenRevocationUseCase;
    }

    public record LoginRequest(String tenantId, String username, String password, String mfaCode) {}
    public record RevokeRequest(String jti, long remainingTtlSeconds) {}

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req, HttpServletRequest request) {
        String clientIp = request.getHeader("X-Forwarded-For");
        if (clientIp == null || clientIp.isBlank()) {
            clientIp = request.getRemoteAddr();
        }

        Result<AuthToken, String> result;
        if (req.tenantId() == null || req.tenantId().isBlank()) {
            // Tenant selection is optional at the login boundary. The Identity
            // Service resolves the authoritative context server-side.
            result = authenticateUseCase.authenticateWithResolvedContext(
                    req.username(), req.password(), req.mfaCode(), clientIp);
        } else {
            try {
                TenantId tenantId = TenantId.of(req.tenantId());
                result = authenticateUseCase.authenticateWithPassword(
                        tenantId, req.username(), req.password(), req.mfaCode(), clientIp);
            } catch (IllegalArgumentException ex) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "AUTHENTICATION_FAILED", "message", "Invalid authentication context"));
            }
        }

        if (result.isSuccess()) {
            return ResponseEntity.ok(result.getValue().orElseThrow());
        }

        String err = result.getError().orElse("Unauthorized");
        if (err.startsWith("MFA_REQUIRED")) {
            return ResponseEntity.status(HttpStatus.PRECONDITION_REQUIRED)
                    .body(Map.of("error", "MFA_REQUIRED", "message", err));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("error", "AUTHENTICATION_FAILED", "message", err));
    }

    @PostMapping("/revoke")
    public ResponseEntity<?> revoke(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody RevokeRequest req) {

        if (!isPrivileged(jwt)) {
            return forbidden("INSUFFICIENT_PRIVILEGE");
        }

        if (req.jti() == null || req.jti().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_JTI"));
        }

        try {
            UUID requestedJti = UUID.fromString(req.jti());
            UUID tokenJti = UUID.fromString(jwt.getClaimAsString("jti"));

            // A tenant administrator may revoke only its own token or a token
            // explicitly identified by a future server-side session registry.
            // For now, cross-token revocation is reserved for security admins.
            if (!isSecurityAdmin(jwt) && !requestedJti.equals(tokenJti)) {
                return forbidden("TOKEN_OWNERSHIP_REQUIRED");
            }

            long ttl = Math.max(0, Math.min(req.remainingTtlSeconds(), 900));
            Result<Void, String> result = tokenRevocationUseCase.revokeTokenByJti(requestedJti, ttl);

            if (result.isSuccess()) {
                return ResponseEntity.ok(Map.of("status", "REVOKED", "jti", req.jti()));
            }
            return ResponseEntity.badRequest()
                    .body(Map.of("error", result.getError().orElse("Revocation failed")));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_JTI"));
        }
    }

    @PostMapping("/revoke-user/{userId}")
    public ResponseEntity<?> revokeUser(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String userId) {

        if (!isPrivileged(jwt)) {
            return forbidden("INSUFFICIENT_PRIVILEGE");
        }

        try {
            UUID targetUser = UUID.fromString(userId);
            UUID callerUser = UUID.fromString(jwt.getSubject());

            if (!isSecurityAdmin(jwt) && !targetUser.equals(callerUser)) {
                return forbidden("USER_OWNERSHIP_REQUIRED");
            }

            Result<Void, String> result = tokenRevocationUseCase.revokeAllUserSessions(UserId.of(userId));
            if (result.isSuccess()) {
                return ResponseEntity.ok(Map.of(
                        "status", "ALL_USER_SESSIONS_REVOKED",
                        "userId", userId));
            }
            return ResponseEntity.badRequest()
                    .body(Map.of("error", result.getError().orElse("User revocation failed")));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_USER_ID"));
        }
    }

    private static boolean isPrivileged(Jwt jwt) {
        return isSecurityAdmin(jwt) || hasAuthority(jwt, "ROLE_TENANT_ADMIN");
    }

    private static boolean isSecurityAdmin(Jwt jwt) {
        return hasAuthority(jwt, "ROLE_SECURITY_ADMIN")
                || hasAuthority(jwt, "ROLE_SUPER_ADMIN");
    }

    private static boolean hasAuthority(Jwt jwt, String authority) {
        Object roles = jwt.getClaims().get("roles");
        if (roles instanceof Collection<?> values) {
            return values.stream().map(String::valueOf).anyMatch(authority::equals);
        }
        return roles != null && authority.equals(String.valueOf(roles));
    }

    private static ResponseEntity<Map<String, String>> forbidden(String error) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", error));
    }
}
