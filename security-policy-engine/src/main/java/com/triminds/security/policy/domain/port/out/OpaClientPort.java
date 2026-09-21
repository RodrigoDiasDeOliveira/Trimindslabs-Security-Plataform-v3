package com.triminds.security.policy.domain.port.out;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.shared.domain.Result;

public interface OpaClientPort {
    Result<PolicyDecision, String> queryOpa(EvaluationContext context);
}
