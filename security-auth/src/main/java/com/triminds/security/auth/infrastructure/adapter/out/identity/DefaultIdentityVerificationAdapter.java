package com.triminds.security.auth.infrastructure.adapter.out.identity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.triminds.security.auth.domain.port.out.IdentityVerificationPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.OrganizationId;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;

/**
 * Fail-closed HTTP adapter connecting Auth Service to Identity Service boundary.
 * Propagates X-TSL-Service-Token and verifies tenant/identity credentials.
 */
@Component
public class DefaultIdentityVerificationAdapter implements IdentityVerificationPort {

    private static final Logger log = LoggerFactory.getLogger(DefaultIdentityVerificationAdapter.class);

    private final String baseUrl;
    private final String serviceToken;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    public DefaultIdentityVerificationAdapter(
            @Value("${triminds.auth.identity.base-url:${IDENTITY_SERVICE_URL:http://localhost:8081}}") String baseUrl,
            @Value("${triminds.auth.identity.service-token:${TSL_IDENTITY_SERVICE_TOKEN:}}") String serviceToken) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.serviceToken = serviceToken;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public Result<VerifiedIdentity, String> verifyCredentials(TenantId tenantId, String username, String password) {
        if (serviceToken == null || serviceToken.isBlank()) {
            log.error("Internal service token (X-TSL-Service-Token) is not configured. Failing closed.");
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        }

        try {
            String requestPayload = objectMapper.writeValueAsString(new VerifyPayload(
                    tenantId.toString(),
                    username,
                    password
            ));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/internal/v1/authentication/verify"))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .header("X-TSL-Service-Token", serviceToken)
                    .POST(HttpRequest.BodyPublishers.ofString(requestPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                if (root == null || !root.hasNonNull("id") || !root.hasNonNull("organizationId")) {
                    log.warn("Malformed identity verification response received from Identity service");
                    return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
                }

                UserId userId = UserId.of(root.get("id").asText());
                OrganizationId organizationId = OrganizationId.of(root.get("organizationId").asText());
                TenantId respTenantId = root.hasNonNull("tenantId") ? TenantId.of(root.get("tenantId").asText()) : null;
                String email = root.hasNonNull("email") ? root.get("email").asText() : "";
                boolean mfaEnabled = root.hasNonNull("mfaEnabled") && root.get("mfaEnabled").asBoolean();

                Set<SecurityRole> roles = new HashSet<>();
                if (root.has("roles") && root.get("roles").isArray()) {
                    for (JsonNode roleNode : root.get("roles")) {
                        String roleStr = roleNode.asText();
                        try {
                            if (roleStr.startsWith("ROLE_")) {
                                roleStr = roleStr.substring(5);
                            }
                            roles.add(SecurityRole.valueOf(roleStr));
                        } catch (IllegalArgumentException e) {
                            log.warn("Unrecognized security role in verification response: {}", roleNode.asText());
                        }
                    }
                }

                return Result.success(new VerifiedIdentity(userId, organizationId, respTenantId, email, roles, mfaEnabled));
            } else if (response.statusCode() == 401) {
                try {
                    JsonNode root = objectMapper.readTree(response.body());
                    String err = root.path("error").asText("INVALID_CREDENTIALS");
                    if ("SERVICE_AUTHENTICATION_FAILED".equals(err)) {
                        log.error("Auth service rejected by Identity: invalid X-TSL-Service-Token");
                        return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
                    }
                    return Result.failure(err);
                } catch (Exception parseEx) {
                    return Result.failure("INVALID_CREDENTIALS");
                }
            } else if (response.statusCode() == 403) {
                log.error("Access forbidden by Identity service (HTTP 403)");
                return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
            } else {
                log.warn("Identity service returned non-success HTTP code: {}", response.statusCode());
                return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
            }
        } catch (HttpTimeoutException te) {
            log.error("Timeout connecting to Identity service at {}", baseUrl, te);
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        } catch (Exception ex) {
            log.error("Failed to connect or communicate with Identity service at {}", baseUrl, ex);
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        }
    }

    @Override
    public Result<VerifiedIdentity, String> verifyCredentials(String username, String password) {
        if (serviceToken == null || serviceToken.isBlank()) {
            log.error("Internal service token (X-TSL-Service-Token) is not configured. Failing closed.");
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        }

        try {
            String requestPayload = objectMapper.writeValueAsString(
                    new ContextlessVerifyPayload(username, password));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/internal/v1/authentication/verify-context"))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .header("X-TSL-Service-Token", serviceToken)
                    .POST(HttpRequest.BodyPublishers.ofString(requestPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            return parseVerificationResponse(response);
        } catch (HttpTimeoutException te) {
            log.error("Timeout connecting to Identity service at {}", baseUrl, te);
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        } catch (Exception ex) {
            log.error("Failed to resolve authentication context through Identity service", ex);
            return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
        }
    }

    @Override
    public boolean verifyMfaCode(UserId userId, String mfaCode) {
        if (serviceToken == null || serviceToken.isBlank() || mfaCode == null || mfaCode.isBlank()) {
            return false;
        }

        try {
            String requestPayload = objectMapper.writeValueAsString(new MfaPayload(
                    userId.toString(),
                    mfaCode
            ));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/internal/v1/authentication/mfa/verify"))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .header("X-TSL-Service-Token", serviceToken)
                    .POST(HttpRequest.BodyPublishers.ofString(requestPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                return root.path("verified").asBoolean(false);
            }
            return false;
        } catch (Exception ex) {
            log.error("Failed to verify MFA code via Identity service", ex);
            return false;
        }
    }

    private Result<VerifiedIdentity, String> parseVerificationResponse(HttpResponse<String> response) throws Exception {
        if (response.statusCode() == 200) {
            JsonNode root = objectMapper.readTree(response.body());
            if (root == null || !root.hasNonNull("id") || !root.hasNonNull("organizationId")) {
                return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
            }

            UserId userId = UserId.of(root.get("id").asText());
            OrganizationId organizationId = OrganizationId.of(root.get("organizationId").asText());
            TenantId respTenantId = root.hasNonNull("tenantId")
                    ? TenantId.of(root.get("tenantId").asText())
                    : null;
            String email = root.hasNonNull("email") ? root.get("email").asText() : "";
            boolean mfaEnabled = root.hasNonNull("mfaEnabled") && root.get("mfaEnabled").asBoolean();

            Set<SecurityRole> roles = new HashSet<>();
            if (root.has("roles") && root.get("roles").isArray()) {
                for (JsonNode roleNode : root.get("roles")) {
                    String roleStr = roleNode.asText();
                    try {
                        if (roleStr.startsWith("ROLE_")) roleStr = roleStr.substring(5);
                        roles.add(SecurityRole.valueOf(roleStr));
                    } catch (IllegalArgumentException e) {
                        log.warn("Unrecognized security role in verification response: {}", roleNode.asText());
                    }
                }
            }
            return Result.success(new VerifiedIdentity(userId, organizationId, respTenantId, email, roles, mfaEnabled));
        }

        if (response.statusCode() == 401) {
            try {
                JsonNode root = objectMapper.readTree(response.body());
                String err = root.path("error").asText("INVALID_CREDENTIALS");
                if ("SERVICE_AUTHENTICATION_FAILED".equals(err)) {
                    return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
                }
                return Result.failure(err);
            } catch (Exception parseEx) {
                return Result.failure("INVALID_CREDENTIALS");
            }
        }
        return Result.failure("IDENTITY_SERVICE_UNAVAILABLE");
    }

    private record VerifyPayload(String tenantId, String username, String password) {}
    private record ContextlessVerifyPayload(String username, String password) {}
    private record MfaPayload(String identityId, String code) {}
}
