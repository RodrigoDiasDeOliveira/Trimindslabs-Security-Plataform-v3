package com.triminds.security.access.infrastructure.adapter.in.web;

import com.triminds.security.access.domain.model.AccessRule;
import com.triminds.security.access.domain.port.in.ManageAccessRuleUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * REST Controller for tenant-scoped Access Rules and IAM policies.
 *
 * Tenant and actor identity are derived from the validated JWT rather than
 * from request parameters.
 */
@RestController
@RequestMapping("/api/v1/access")
public class AccessControlController {

    private final ManageAccessRuleUseCase manageAccessRuleUseCase;

    public AccessControlController(ManageAccessRuleUseCase manageAccessRuleUseCase) {
        this.manageAccessRuleUseCase = manageAccessRuleUseCase;
    }

    public record CreateRuleRequest(
            String ruleName,
            String resourcePattern,
            String action,
            String effect,
            String requiredRole,
            String conditionsJson
    ) {}

    @PostMapping("/rules")
    public ResponseEntity<?> createRule(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody CreateRuleRequest req) {

        Set<SecurityRole> callerRoles = rolesFrom(jwt);
        SecurityRole highestCallerRole = highestRole(callerRoles);

        if (highestCallerRole.getPrecedence() < SecurityRole.TENANT_ADMIN.getPrecedence()) {
            return forbidden("INSUFFICIENT_PRIVILEGE");
        }

        SecurityRole requiredRole = SecurityRole.fromString(req.requiredRole());
        if (requiredRole == SecurityRole.ANONYMOUS) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_REQUIRED_ROLE"));
        }

        if (requiredRole.getPrecedence() > highestCallerRole.getPrecedence()) {
            return forbidden("ROLE_GRANT_EXCEEDS_CALLER_AUTHORITY");
        }

        TenantId callerTenant = tenantFrom(jwt);
        String actor = jwt.getSubject();

        AccessRule rule = new AccessRule(
                UUID.randomUUID(),
                callerTenant,
                req.ruleName(),
                req.resourcePattern(),
                req.action(),
                req.effect(),
                requiredRole,
                req.conditionsJson(),
                null
        );

        Result<AccessRule, String> result = manageAccessRuleUseCase.createRule(rule, actor);
        if (result.isSuccess()) {
            return ResponseEntity.status(HttpStatus.CREATED).body(result.getValue().orElseThrow());
        }
        return ResponseEntity.badRequest()
                .body(Map.of("error", result.getError().orElse("Creation failed")));
    }

    @GetMapping("/rules/tenant/{tenantId}")
    public ResponseEntity<?> listRules(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String tenantId) {

        TenantId requestedTenant = TenantId.of(tenantId);
        if (!canAccessTenant(jwt, requestedTenant)) {
            return forbidden("CROSS_TENANT_ACCESS_DENIED");
        }

        Set<SecurityRole> callerRoles = rolesFrom(jwt);
        if (highestRole(callerRoles).getPrecedence() < SecurityRole.SECURITY_ANALYST.getPrecedence()) {
            return forbidden("INSUFFICIENT_PRIVILEGE");
        }

        return ResponseEntity.ok(manageAccessRuleUseCase.listRulesByTenant(requestedTenant));
    }

    @DeleteMapping("/rules/{tenantId}/{ruleId}")
    public ResponseEntity<?> deleteRule(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String tenantId,
            @PathVariable String ruleId) {

        TenantId requestedTenant = TenantId.of(tenantId);
        if (!canAccessTenant(jwt, requestedTenant)) {
            return forbidden("CROSS_TENANT_ACCESS_DENIED");
        }

        if (highestRole(rolesFrom(jwt)).getPrecedence() < SecurityRole.TENANT_ADMIN.getPrecedence()) {
            return forbidden("INSUFFICIENT_PRIVILEGE");
        }

        Result<Void, String> result = manageAccessRuleUseCase.deleteRule(
                requestedTenant,
                UUID.fromString(ruleId),
                jwt.getSubject()
        );

        if (result.isSuccess()) {
            return ResponseEntity.ok(Map.of("status", "DELETED", "ruleId", ruleId));
        }
        return ResponseEntity.badRequest()
                .body(Map.of("error", result.getError().orElse("Deletion failed")));
    }

    private static boolean canAccessTenant(Jwt jwt, TenantId requestedTenant) {
        SecurityRole highest = highestRole(rolesFrom(jwt));
        if (highest == SecurityRole.SUPER_ADMIN) {
            return true;
        }
        return requestedTenant.equals(tenantFrom(jwt));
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
        if (roles instanceof Collection<?> values) {
            return values.stream()
                    .map(String::valueOf)
                    .map(SecurityRole::fromString)
                    .collect(Collectors.toSet());
        }
        if (roles != null) {
            return Set.of(SecurityRole.fromString(String.valueOf(roles)));
        }
        return Set.of(SecurityRole.ANONYMOUS);
    }

    private static SecurityRole highestRole(Set<SecurityRole> roles) {
        return roles.stream()
                .max(Comparator.comparingInt(SecurityRole::getPrecedence))
                .orElse(SecurityRole.ANONYMOUS);
    }

    private static ResponseEntity<Map<String, String>> forbidden(String error) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", error));
    }
}
