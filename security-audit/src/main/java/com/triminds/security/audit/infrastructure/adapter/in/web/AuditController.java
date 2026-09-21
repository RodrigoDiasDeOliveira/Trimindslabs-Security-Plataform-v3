package com.triminds.security.audit.infrastructure.adapter.in.web;

import com.triminds.security.audit.domain.model.AuditEntry;
import com.triminds.security.audit.domain.model.ChainVerificationResult;
import com.triminds.security.audit.domain.port.in.AppendAuditEventUseCase;
import com.triminds.security.audit.domain.port.in.VerifyAuditChainUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * REST Controller for Audit Log Ingestion, Querying, and Cryptographic Hash-Chain Verification.
 */
@RestController
@RequestMapping("/api/v1/audit")
public class AuditController {

    private final AppendAuditEventUseCase appendAuditEventUseCase;
    private final VerifyAuditChainUseCase verifyAuditChainUseCase;

    public AuditController(AppendAuditEventUseCase appendAuditEventUseCase, VerifyAuditChainUseCase verifyAuditChainUseCase) {
        this.appendAuditEventUseCase = appendAuditEventUseCase;
        this.verifyAuditChainUseCase = verifyAuditChainUseCase;
    }

    public record IngestAuditRequest(
            String tenantId,
            String actorId,
            String action,
            String resource,
            String status,
            String payloadJson,
            String clientIp
    ) {}

    @PostMapping("/events")
    public ResponseEntity<?> appendEvent(@RequestBody IngestAuditRequest req) {
        Result<AuditEntry, String> result = appendAuditEventUseCase.appendEvent(
                TenantId.of(req.tenantId()),
                UserId.of(req.actorId()),
                req.action(),
                req.resource(),
                req.status(),
                req.payloadJson() != null ? req.payloadJson() : "{}",
                req.clientIp() != null ? req.clientIp() : "127.0.0.1"
        );

        if (result.isSuccess()) {
            return ResponseEntity.ok(result.getValue().orElseThrow());
        }
        return ResponseEntity.badRequest().body(Map.of("error", result.getError().orElse("Append failed")));
    }

    @GetMapping("/tenant/{tenantId}/verify")
    public ResponseEntity<ChainVerificationResult> verifyChain(@PathVariable String tenantId) {
        ChainVerificationResult result = verifyAuditChainUseCase.verifyTenantChain(TenantId.of(tenantId));
        return ResponseEntity.ok(result);
    }

    @GetMapping("/tenant/{tenantId}/entries")
    public ResponseEntity<List<AuditEntry>> getLatestEntries(@PathVariable String tenantId, @RequestParam(defaultValue = "50") int limit) {
        return ResponseEntity.ok(verifyAuditChainUseCase.getLatestEntries(TenantId.of(tenantId), limit));
    }
}
