package com.triminds.security.policy.domain.port.in;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.shared.domain.Result;

public interface EvaluatePolicyUseCase {
    Result<PolicyDecision, String> evaluate(EvaluationContext context);
    void invalidateTenantDecisions(String tenantId);
}
