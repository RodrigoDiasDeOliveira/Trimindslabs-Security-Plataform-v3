package com.triminds.security.risk.infrastructure.adapter.in.web;

import com.triminds.security.risk.domain.model.RiskAssessment;
import com.triminds.security.risk.domain.port.in.AssessRiskUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * REST Controller for CARTA risk evaluation and telemetry queries.
 */
@RestController
@RequestMapping("/api/v1/risk")
public class RiskAssessmentController {

    private final AssessRiskUseCase assessRiskUseCase;

    public RiskAssessmentController(AssessRiskUseCase assessRiskUseCase) {
        this.assessRiskUseCase = assessRiskUseCase;
    }

    public record RiskEvaluateRequest(String tenantId, String userId, String action) {}

    @PostMapping("/evaluate")
    public ResponseEntity<?> evaluate(@RequestBody RiskEvaluateRequest req, HttpServletRequest request) {
        String clientIp = request.getHeader("X-Forwarded-For");
        if (clientIp == null || clientIp.isBlank()) {
            clientIp = request.getRemoteAddr();
        }
        String userAgent = request.getHeader("User-Agent");

        Result<RiskAssessment, String> result = assessRiskUseCase.assessSession(
                TenantId.of(req.tenantId()),
                UserId.of(req.userId()),
                clientIp,
                userAgent != null ? userAgent : "Unknown",
                req.action() != null ? req.action() : "ACCESS"
        );

        if (result.isSuccess()) {
            return ResponseEntity.ok(result.getValue().orElseThrow());
        }
        return ResponseEntity.badRequest().body(Map.of("error", result.getError().orElse("Assessment failed")));
    }
}
