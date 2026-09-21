package com.triminds.security.access.domain.model;

import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;

import java.time.Instant;
import java.util.UUID;

public class AccessRule {
    private final UUID id;
    private final TenantId tenantId;
    private final String ruleName;
    private final String resourcePattern;
    private final String action;
    private final String effect; // ALLOW, DENY
    private final SecurityRole requiredRole;
    private final String conditionsJson;
    private final Instant createdAt;

    public AccessRule(UUID id, TenantId tenantId, String ruleName, String resourcePattern,
                      String action, String effect, SecurityRole requiredRole, String conditionsJson, Instant createdAt) {
        this.id = id != null ? id : UUID.randomUUID();
        this.tenantId = tenantId;
        this.ruleName = ruleName;
        this.resourcePattern = resourcePattern;
        this.action = action;
        this.effect = effect != null ? effect : "ALLOW";
        this.requiredRole = requiredRole;
        this.conditionsJson = conditionsJson;
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    public UUID getId() { return id; }
    public TenantId getTenantId() { return tenantId; }
    public String getRuleName() { return ruleName; }
    public String getResourcePattern() { return resourcePattern; }
    public String getAction() { return action; }
    public String getEffect() { return effect; }
    public SecurityRole getRequiredRole() { return requiredRole; }
    public String getConditionsJson() { return conditionsJson; }
    public Instant getCreatedAt() { return createdAt; }
}
