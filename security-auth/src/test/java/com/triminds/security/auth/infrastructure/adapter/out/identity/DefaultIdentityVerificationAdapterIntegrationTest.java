package com.triminds.security.auth.infrastructure.adapter.out.identity;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.OrganizationId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class DefaultIdentityVerificationAdapterIntegrationTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void sendsServiceTokenAndMapsVerifiedIdentityAcrossHttpBoundary() throws Exception {
        AtomicReference<String> presentedToken = new AtomicReference<>();
        AtomicReference<String> requestBody = new AtomicReference<>();

        server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/internal/v1/authentication/verify", exchange -> {
            presentedToken.set(exchange.getRequestHeaders().getFirst("X-TSL-Service-Token"));
            requestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            respond(exchange, 200, """
                    {"id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                     "organizationId":"33333333-3333-3333-3333-333333333333",
                     "tenantId":"11111111-1111-1111-1111-111111111111",
                     "email":"admin@acme.example",
                     "roles":["ROLE_TENANT_ADMIN"],
                     "mfaEnabled":false}
                    """);
        });
        server.start();

        var adapter = new DefaultIdentityVerificationAdapter(
                "http://localhost:" + server.getAddress().getPort(),
                "integration-service-token");

        var result = adapter.verifyCredentials(
                TenantId.of("11111111-1111-1111-1111-111111111111"),
                "admin",
                "StrongBootstrapPassword!2026");

        assertTrue(result.isSuccess());
        var identity = result.getValue().orElseThrow();
        assertEquals("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", identity.id().toString());
        assertEquals("33333333-3333-3333-3333-333333333333", identity.organizationId().toString());
        assertEquals("11111111-1111-1111-1111-111111111111", identity.tenantId().toString());
        assertEquals("admin@acme.example", identity.email());
        assertTrue(identity.roles().stream().anyMatch(r -> r.getAuthority().equals("ROLE_TENANT_ADMIN")));
        assertFalse(identity.mfaEnabled());
        assertEquals("integration-service-token", presentedToken.get());
        assertTrue(requestBody.get().contains("StrongBootstrapPassword!2026"));
        assertTrue(requestBody.get().contains("11111111-1111-1111-1111-111111111111"));
    }

    @Test
    void mapsIdentityServiceFailureToUnavailableResult() throws Exception {
        server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/internal/v1/authentication/verify",
                exchange -> respond(exchange, 503, "{\"error\":\"SERVICE_UNAVAILABLE\"}"));
        server.start();

        var adapter = new DefaultIdentityVerificationAdapter(
                "http://localhost:" + server.getAddress().getPort(),
                "integration-service-token");

        var result = adapter.verifyCredentials(
                TenantId.of("11111111-1111-1111-1111-111111111111"),
                "admin",
                "StrongBootstrapPassword!2026");

        assertTrue(result.isFailure());
        assertEquals("IDENTITY_SERVICE_UNAVAILABLE", result.getError().orElseThrow());
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, payload.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(payload);
        }
    }
}
