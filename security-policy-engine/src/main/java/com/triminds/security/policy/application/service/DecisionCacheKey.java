package com.triminds.security.policy.application.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.shared.domain.SecurityRole;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

final class DecisionCacheKey {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper()
            .findAndRegisterModules()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);

    private DecisionCacheKey() {
    }

    static String from(EvaluationContext context) {
        Map<String, Object> inputs = new LinkedHashMap<>();
        inputs.put("userId", context.userId().toString());
        inputs.put("tenantId", context.tenantId().toString());
        inputs.put("roles", context.roles().stream().map(SecurityRole::getAuthority).sorted().toList());
        inputs.put("action", context.action());
        inputs.put("resourceType", context.resourceType());
        inputs.put("resourceId", context.resourceId());
        inputs.put("resourceTenantId", context.resourceTenantId().toString());
        inputs.put("resourceOwnerId", context.resourceOwnerId());
        inputs.put("clientRiskScore", context.clientRiskScore());
        inputs.put("clientIp", context.clientIp());
        inputs.put("environmentAttributes", context.environmentAttributes() == null
                ? null
                : new TreeMap<>(context.environmentAttributes()));

        try {
            byte[] canonicalInputs = OBJECT_MAPPER.writeValueAsBytes(inputs);
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonicalInputs);
            return "decision:" + context.tenantId() + ":" + HexFormat.of().formatHex(digest);
        } catch (JsonProcessingException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("Unable to create policy decision cache key", e);
        }
    }
}
