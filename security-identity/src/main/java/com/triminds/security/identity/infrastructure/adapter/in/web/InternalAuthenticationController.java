package com.triminds.security.identity.infrastructure.adapter.in.web;

import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.identity.domain.port.in.VerifyMfaUseCase;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

@RestController
@RequestMapping("/internal/v1/authentication")
public class InternalAuthenticationController {
    private final VerifyCredentialsUseCase useCase;
    private final VerifyMfaUseCase mfaUseCase;
    private final byte[] serviceToken;

    public InternalAuthenticationController(
            VerifyCredentialsUseCase useCase,
            VerifyMfaUseCase mfaUseCase,
            @Value("${triminds.identity.internal.service-token:}") String configuredToken) {
        this.useCase = useCase;
        this.mfaUseCase = mfaUseCase;
        this.serviceToken = configuredToken.getBytes(StandardCharsets.UTF_8);
    }

    @PostMapping("/verify")
    public ResponseEntity<?> verify(
            @RequestHeader(name = "X-TSL-Service-Token", required = false) String presentedToken,
            @RequestBody VerifyRequest request) {
        if (!authorized(presentedToken)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "SERVICE_AUTHENTICATION_FAILED"));
        }

        Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result =
                useCase.verifyCredentials(TenantId.of(request.tenantId()),
                        request.username(), request.password());

        return response(result);
    }

    /**
     * Contextless authentication for single-organization/local deployments.
     * The Identity Service resolves the authoritative tenant membership.
     */
    @PostMapping("/verify-context")
    public ResponseEntity<?> verifyContext(
            @RequestHeader(name = "X-TSL-Service-Token", required = false) String presentedToken,
            @RequestBody ContextlessVerifyRequest request) {
        if (!authorized(presentedToken)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "SERVICE_AUTHENTICATION_FAILED"));
        }

        return response(useCase.verifyCredentials(request.username(), request.password()));
    }

    @PostMapping("/mfa/verify")
    public ResponseEntity<?> verifyMfa(
            @RequestHeader(name = "X-TSL-Service-Token", required = false) String presentedToken,
            @RequestBody MfaRequest request) {
        if (!authorized(presentedToken)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "SERVICE_AUTHENTICATION_FAILED"));
        }
        try {
            Result<Boolean, String> result =
                    mfaUseCase.verifyTotp(UserId.of(request.identityId()), request.code());
            if (result.isSuccess()) {
                return ResponseEntity.ok(Map.of("verified", true));
            }
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("verified", false,
                            "error", result.getError().orElse("MFA_VERIFICATION_FAILED")));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", "INVALID_IDENTITY_ID"));
        }
    }

    private ResponseEntity<?> response(Result<VerifyCredentialsUseCase.VerifiedIdentity, String> result) {
        if (result.isSuccess()) {
            return ResponseEntity.ok(result.getValue().orElseThrow());
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("error", result.getError().orElse("AUTHENTICATION_FAILED")));
    }

    private boolean authorized(String presentedToken) {
        if (serviceToken.length == 0 || presentedToken == null) {
            return false;
        }
        return MessageDigest.isEqual(serviceToken,
                presentedToken.getBytes(StandardCharsets.UTF_8));
    }

    public record VerifyRequest(String tenantId, String username, String password) {}
    public record ContextlessVerifyRequest(String username, String password) {}
    public record MfaRequest(String identityId, String code) {}
}
