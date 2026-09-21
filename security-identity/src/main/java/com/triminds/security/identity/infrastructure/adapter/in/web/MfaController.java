package com.triminds.security.identity.infrastructure.adapter.in.web;

import com.triminds.security.identity.domain.port.in.VerifyMfaUseCase;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.UserId;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/mfa")
public class MfaController {

    private final VerifyMfaUseCase verifyMfaUseCase;

    public MfaController(VerifyMfaUseCase verifyMfaUseCase) {
        this.verifyMfaUseCase = verifyMfaUseCase;
    }

    public record VerifyOtpRequest(String identityId, String code) {}

    @PostMapping("/enroll/{identityId}")
    public ResponseEntity<?> enroll(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String identityId) {

        ResponseEntity<?> ownershipError = requireSelf(jwt, identityId);
        if (ownershipError != null) {
            return ownershipError;
        }

        Result<String, String> result = verifyMfaUseCase.enrollTotp(UserId.of(identityId));
        if (result.isSuccess()) {
            return ResponseEntity.ok(Map.of(
                    "status", "ENROLLED",
                    "secret", result.getValue().orElseThrow()
            ));
        }
        return ResponseEntity.badRequest()
                .body(Map.of("error", result.getError().orElse("Enrollment failed")));
    }

    @PostMapping("/verify")
    public ResponseEntity<?> verify(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody VerifyOtpRequest req) {

        if (req.identityId() == null || req.identityId().isBlank()
                || req.code() == null || req.code().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_MFA_REQUEST"));
        }

        ResponseEntity<?> ownershipError = requireSelf(jwt, req.identityId());
        if (ownershipError != null) {
            return ownershipError;
        }

        Result<Boolean, String> result =
                verifyMfaUseCase.verifyTotp(UserId.of(req.identityId()), req.code());

        if (result.isSuccess()) {
            return ResponseEntity.ok(Map.of(
                    "verified", true,
                    "status", "AUTHENTICATED"
            ));
        }
        return ResponseEntity.badRequest()
                .body(Map.of("verified", false, "error",
                        result.getError().orElse("Verification failed")));
    }

    private ResponseEntity<?> requireSelf(Jwt jwt, String identityId) {
        try {
            UUID authenticatedId = UUID.fromString(jwt.getSubject());
            UUID requestedId = UUID.fromString(identityId);
            if (!authenticatedId.equals(requestedId)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(Map.of("error", "IDENTITY_OWNERSHIP_REQUIRED"));
            }
            return null;
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "INVALID_AUTHENTICATED_IDENTITY"));
        }
    }
}
