package com.triminds.security.policy.infrastructure.adapter.out.opa;

import com.fasterxml.jackson.databind.JsonNode;
import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.out.OpaClientPort;
import com.triminds.security.shared.domain.Result;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class OpaHttpAdapter implements OpaClientPort {
    private static final Logger log = LoggerFactory.getLogger(OpaHttpAdapter.class);

    private final RestClient restClient;
    private final String opaUrl;

    public OpaHttpAdapter(
            @Value("${triminds.policy.opa.url}") String opaUrl,
            @Value("${triminds.policy.opa.timeout-ms:1500}") long timeoutMs) {
        if (timeoutMs <= 0) {
            throw new IllegalArgumentException("OPA timeout must be positive");
        }

        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofMillis(timeoutMs));
        requestFactory.setReadTimeout(Duration.ofMillis(timeoutMs));

        this.restClient = RestClient.builder().requestFactory(requestFactory).build();
        this.opaUrl = opaUrl;
    }

    @Override
    public Result<PolicyDecision, String> queryOpa(EvaluationContext ctx) {
        try {
            JsonNode response = restClient.post()
                    .uri(opaUrl)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(requestBody(ctx))
                    .retrieve()
                    .body(JsonNode.class);

            JsonNode authorized = response == null ? null : response.path("result").path("authorized");
            if (authorized == null || !authorized.isBoolean()) {
                String error = "OPA response is missing boolean result.authorized";
                log.error(error);
                return Result.failure(error);
            }

            if (authorized.booleanValue()) {
                return Result.success(PolicyDecision.allow("OPA authorized policy", ctx.clientRiskScore()));
            }
            return Result.success(PolicyDecision.deny("OPA denied policy", ctx.clientRiskScore()));
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            log.error("OPA request failed with HTTP status {}", status, e);
            return Result.failure("OPA request failed with HTTP status " + status);
        } catch (RestClientException e) {
            log.error("OPA request failed", e);
            return Result.failure("OPA policy evaluation unavailable");
        }
    }

    private Map<String, Object> requestBody(EvaluationContext context) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("user_id", context.userId().toString());
        subject.put("tenant_id", context.tenantId().toString());
        subject.put("roles", context.roles().stream().map(role -> role.getAuthority()).sorted().toList());

        Map<String, Object> resource = new LinkedHashMap<>();
        resource.put("type", context.resourceType());
        resource.put("id", context.resourceId());
        resource.put("tenant_id", context.resourceTenantId().toString());
        resource.put("owner_id", context.resourceOwnerId());

        Map<String, Object> evaluationContext = new LinkedHashMap<>();
        evaluationContext.put("risk_score", context.clientRiskScore());
        evaluationContext.put("client_ip", context.clientIp());
        evaluationContext.put("attributes", context.environmentAttributes());

        Map<String, Object> input = new LinkedHashMap<>();
        input.put("subject", subject);
        input.put("resource", resource);
        input.put("action", context.action());
        input.put("context", evaluationContext);

        return Map.of("input", input);
    }
}
