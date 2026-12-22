package com.triminds.security.policy.infrastructure.adapter.out.opa;

import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.in.EvaluatePolicyUseCase;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.test.EnabledIfDocker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = {
        "spring.kafka.listener.auto-startup=false",
        "triminds.policy.cache.enabled=false",
        "triminds.policy.opa.timeout-ms=5000"
})
@Testcontainers
@Tag("integration")
@EnabledIfDocker
class OpaPolicyEvaluationIT {

    @Container
    static final GenericContainer<?> OPA = new GenericContainer<>("openpolicyagent/opa:0.68.0")
            .withCopyFileToContainer(
                    MountableFile.forClasspathResource("policies/rbac_abac.rego"),
                    "/policies/rbac_abac.rego")
            .withCommand("run", "--server", "--addr=0.0.0.0:8181", "/policies")
            .withExposedPorts(8181)
            .waitingFor(Wait.forHttp("/v1/data/triminds/authz").forPort(8181).forStatusCode(200));

    @DynamicPropertySource
    static void configureOpa(DynamicPropertyRegistry registry) {
        registry.add("triminds.policy.opa.url", () ->
                "http://" + OPA.getHost() + ":" + OPA.getMappedPort(8181) + "/v1/data/triminds/authz");
    }

    @Autowired
    private EvaluatePolicyUseCase evaluatePolicyUseCase;

    @Test
    @DisplayName("OPA Rego permits a standard user to read a same-tenant owned resource")
    void testSameTenantOwnerIsAllowedByRego() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext context = context(
                userId,
                tenantId,
                Set.of(SecurityRole.STANDARD_USER),
                tenantId,
                userId.toString(),
                20
        );

        PolicyDecision decision = evaluatePolicyUseCase.evaluate(context).getValue().orElseThrow();

        assertThat(decision.allowed()).isTrue();
    }

    @Test
    @DisplayName("OPA Rego denies a tenant administrator accessing another tenant")
    void testCrossTenantResourceIsDeniedByRego() {
        TenantId tenantId = TenantId.random();
        EvaluationContext context = context(
                UserId.random(),
                tenantId,
                Set.of(SecurityRole.TENANT_ADMIN),
                TenantId.random(),
                "another-user",
                20
        );

        PolicyDecision decision = evaluatePolicyUseCase.evaluate(context).getValue().orElseThrow();

        assertThat(decision.allowed()).isFalse();
    }

    @Test
    @DisplayName("OPA Rego denies a high-risk request even for a super administrator")
    void testHighRiskRequestIsDeniedByRego() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext context = context(
                userId,
                tenantId,
                Set.of(SecurityRole.SUPER_ADMIN),
                tenantId,
                userId.toString(),
                85
        );

        PolicyDecision decision = evaluatePolicyUseCase.evaluate(context).getValue().orElseThrow();

        assertThat(decision.allowed()).isFalse();
    }

    private EvaluationContext context(
            UserId userId,
            TenantId tenantId,
            Set<SecurityRole> roles,
            TenantId resourceTenantId,
            String resourceOwnerId,
            int riskScore) {
        return new EvaluationContext(
                userId,
                tenantId,
                roles,
                "READ",
                "DOCUMENT",
                "document-42",
                resourceTenantId,
                resourceOwnerId,
                riskScore,
                "192.0.2.10",
                Map.of("mfa_verified", true)
        );
    }
}
