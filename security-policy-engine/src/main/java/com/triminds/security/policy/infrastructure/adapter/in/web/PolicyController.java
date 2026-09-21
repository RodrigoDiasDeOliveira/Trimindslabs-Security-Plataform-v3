package com.triminds.security.policy.infrastructure.adapter.in.web;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.in.EvaluatePolicyUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Policy Evaluation Web Controller.
 */
@RestController
@RequestMapping("/api/v1/policies")
public class PolicyController {

    private final EvaluatePolicyUseCase evaluatePolicyUseCase;

    public PolicyController(EvaluatePolicyUseCase evaluatePolicyUseCase) {
        this.evaluatePolicyUseCase = evaluatePolicyUseCase;
    }

    public record EvaluateRequest(
            String userId,
            String tenantId,
            Set<String> roles,
            String action,
            String resourceType,
            String resourceId,
            String resourceTenantId,
            String resourceOwnerId,
            int clientRiskScore,
            String clientIp,
            Map<String, Object> environmentAttributes
    ) {}

    @PostMapping("/evaluate")
    public ResponseEntity<?> evaluate(@RequestBody EvaluateRequest req) {
        Set<SecurityRole> roleEnums = req.roles() != null
                ? req.roles().stream().map(SecurityRole::fromString).collect(Collectors.toSet())
                : Set.of(SecurityRole.STANDARD_USER);

        EvaluationContext context = new EvaluationContext(
                UserId.of(req.userId()),
                TenantId.of(req.tenantId()),
                roleEnums,
                req.action(),
                req.resourceType(),
                req.resourceId(),
                req.resourceTenantId() != null ? TenantId.of(req.resourceTenantId()) : TenantId.of(req.tenantId()),
                req.resourceOwnerId(),
                req.clientRiskScore(),
                req.clientIp() != null ? req.clientIp() : "127.0.0.1",
                req.environmentAttributes() != null ? req.environmentAttributes() : Map.of()
        );

        Result<PolicyDecision, String> result = evaluatePolicyUseCase.evaluate(context);
        if (result.isSuccess()) {
            return ResponseEntity.ok(result.getValue().orElseThrow());
        }
        return ResponseEntity.internalServerError().body(Map.of("error", result.getError().orElse("Evaluation error")));
    }

    @PostMapping("/cache/purge/{tenantId}")
    public ResponseEntity<?> purgeCache(@PathVariable String tenantId) {
        evaluatePolicyUseCase.invalidateTenantDecisions(tenantId);
        return ResponseEntity.ok(Map.of("status", "PURGED", "tenantId", tenantId));
    }
}
