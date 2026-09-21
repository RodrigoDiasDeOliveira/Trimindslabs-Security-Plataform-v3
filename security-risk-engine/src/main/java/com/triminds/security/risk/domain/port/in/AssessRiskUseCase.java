package com.triminds.security.risk.domain.port.in;

import com.triminds.security.risk.domain.model.RiskAssessment;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;

public interface AssessRiskUseCase {
    Result<RiskAssessment, String> assessSession(TenantId tenantId, UserId userId, String clientIp, String userAgent, String action);
}
