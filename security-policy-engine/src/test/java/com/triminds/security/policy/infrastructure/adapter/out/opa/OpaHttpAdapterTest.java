package com.triminds.security.policy.infrastructure.adapter.out.opa;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.triminds.security.policy.domain.model.EvaluationContext;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class OpaHttpAdapterTest {

    private static final String POLICY_PATH = "/v1/data/triminds/authz";
    private static final AtomicInteger RESPONSE_STATUS = new AtomicInteger(200);
    private static final AtomicReference<String> RESPONSE_BODY =
            new AtomicReference<>("{\"result\":{\"authorized\":true}}");
    private static final AtomicReference<String> REQUEST_METHOD = new AtomicReference<>();
    private static final AtomicReference<String> REQUEST_PATH = new AtomicReference<>();
    private static final AtomicReference<String> REQUEST_CONTENT_TYPE = new AtomicReference<>();
    private static final AtomicReference<String> REQUEST_BODY = new AtomicReference<>();
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private static HttpServer server;
    private static String opaUrl;

    @BeforeAll
    static void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(POLICY_PATH, OpaHttpAdapterTest::handleRequest);
        server.start();
        opaUrl = "http://127.0.0.1:" + server.getAddress().getPort() + POLICY_PATH;
    }

    @AfterAll
    static void stopServer() {
        server.stop(0);
    }

    @BeforeEach
    void resetServerResponse() {
        RESPONSE_STATUS.set(200);
        RESPONSE_BODY.set("{\"result\":{\"authorized\":true}}");
        REQUEST_METHOD.set(null);
        REQUEST_PATH.set(null);
        REQUEST_CONTENT_TYPE.set(null);
        REQUEST_BODY.set(null);
    }

    @Test
    @DisplayName("OPA HTTP adapter posts the full policy input and returns the OPA decision")
    void testPostsPolicyInputAndReturnsDecision() throws Exception {
        TenantId tenantId = TenantId.random();
        TenantId resourceTenantId = TenantId.random();
        UserId userId = UserId.random();
        EvaluationContext context = new EvaluationContext(
                userId,
                tenantId,
                Set.of(SecurityRole.TENANT_ADMIN),
                "READ",
                "DOCUMENT",
                "document-42",
                resourceTenantId,
                null,
                35,
                "192.0.2.10",
                Map.of("mfa_verified", true)
        );

        Result<PolicyDecision, String> result = adapter().queryOpa(context);

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getValue().orElseThrow().allowed()).isTrue();
        assertThat(REQUEST_METHOD.get()).isEqualTo("POST");
        assertThat(REQUEST_PATH.get()).isEqualTo(POLICY_PATH);
        assertThat(REQUEST_CONTENT_TYPE.get()).startsWith("application/json");

        JsonNode input = OBJECT_MAPPER.readTree(REQUEST_BODY.get()).path("input");
        assertThat(input.path("subject").path("user_id").asText()).isEqualTo(userId.toString());
        assertThat(input.path("subject").path("tenant_id").asText()).isEqualTo(tenantId.toString());
        assertThat(input.path("subject").path("roles").toString()).contains(SecurityRole.TENANT_ADMIN.getAuthority());
        assertThat(input.path("resource").path("tenant_id").asText()).isEqualTo(resourceTenantId.toString());
        assertThat(input.path("resource").path("owner_id").isNull()).isTrue();
        assertThat(input.path("action").asText()).isEqualTo("READ");
        assertThat(input.path("context").path("risk_score").asInt()).isEqualTo(35);
        assertThat(input.path("context").path("client_ip").asText()).isEqualTo("192.0.2.10");
        assertThat(input.path("context").path("attributes").path("mfa_verified").asBoolean()).isTrue();
    }

    @Test
    @DisplayName("OPA false decision returns a successful deny result")
    void testReturnsDenyForFalseOpaDecision() {
        RESPONSE_BODY.set("{\"result\":{\"authorized\":false}}");

        Result<PolicyDecision, String> result = adapter().queryOpa(context());

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getValue().orElseThrow().allowed()).isFalse();
    }

    @Test
    @DisplayName("OPA response without a boolean decision is surfaced as an error")
    void testRejectsMissingDecision() {
        RESPONSE_BODY.set("{\"result\":{}}");

        Result<PolicyDecision, String> result = adapter().queryOpa(context());

        assertThat(result.isFailure()).isTrue();
        assertThat(result.getError()).contains("OPA response is missing boolean result.authorized");
    }

    @Test
    @DisplayName("OPA HTTP failures are surfaced instead of becoming successful denies")
    void testSurfacesOpaHttpFailure() {
        RESPONSE_STATUS.set(503);
        RESPONSE_BODY.set("{\"error\":\"unavailable\"}");

        Result<PolicyDecision, String> result = adapter().queryOpa(context());

        assertThat(result.isFailure()).isTrue();
        assertThat(result.getError()).contains("OPA request failed with HTTP status 503");
    }

    private OpaHttpAdapter adapter() {
        return new OpaHttpAdapter(opaUrl, 1_500);
    }

    private EvaluationContext context() {
        TenantId tenantId = TenantId.random();
        UserId userId = UserId.random();
        return new EvaluationContext(
                userId,
                tenantId,
                Set.of(SecurityRole.STANDARD_USER),
                "READ",
                "DOCUMENT",
                "document-42",
                tenantId,
                userId.toString(),
                10,
                "192.0.2.10",
                Map.of()
        );
    }

    private static void handleRequest(HttpExchange exchange) throws IOException {
        REQUEST_METHOD.set(exchange.getRequestMethod());
        REQUEST_PATH.set(exchange.getRequestURI().getPath());
        REQUEST_CONTENT_TYPE.set(exchange.getRequestHeaders().getFirst("Content-Type"));
        try (InputStream request = exchange.getRequestBody()) {
            REQUEST_BODY.set(new String(request.readAllBytes(), StandardCharsets.UTF_8));
        }

        byte[] response = RESPONSE_BODY.get().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(RESPONSE_STATUS.get(), response.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(response);
        } finally {
            exchange.close();
        }
    }
}
