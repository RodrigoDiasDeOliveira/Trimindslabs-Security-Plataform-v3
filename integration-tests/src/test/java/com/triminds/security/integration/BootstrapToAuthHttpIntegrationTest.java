package com.triminds.security.integration;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.triminds.security.auth.domain.port.out.KeyManagementPort;
import com.triminds.security.auth.domain.port.out.RevocationStorePort;
import com.triminds.security.auth.domain.port.out.SigningPort;
import com.triminds.security.identity.SecurityIdentityApplication;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.boot.test.context.TestConfiguration;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@Testcontainers
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class BootstrapToAuthHttpIntegrationTest {

    private static final String BOOTSTRAP_SECRET = "integration-bootstrap-secret-2026";
    private static final String SERVICE_TOKEN = "integration-service-token-2026";
    private static final String TENANT_KEY = "e2e-tenant";
    private static final String USERNAME = "e2e-admin";
    private static final String PASSWORD = "integration-password-123";
    private static final String EMAIL = "e2e-admin@triminds.test";

    @Container
    static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("triminds_identity")
                    .withUsername("triminds")
                    .withPassword("triminds_secret");

    private ConfigurableApplicationContext identity;
    private ConfigurableApplicationContext auth;
    private HttpClient http;
    private String tenantId;
    private String identityId;

    @BeforeAll
    void startServices() throws Exception {
        identity = new SpringApplicationBuilder(SecurityIdentityApplication.class)
                .properties(
                        "server.port=0",
                        "spring.datasource.url=" + POSTGRES.getJdbcUrl(),
                        "spring.datasource.username=" + POSTGRES.getUsername(),
                        "spring.datasource.password=" + POSTGRES.getPassword(),
                        "DB_URL=" + POSTGRES.getJdbcUrl(),
                        "DB_USERNAME=" + POSTGRES.getUsername(),
                        "DB_PASSWORD=" + POSTGRES.getPassword(),
                        "triminds.identity.bootstrap.enabled=true",
                        "triminds.identity.bootstrap.secret=" + BOOTSTRAP_SECRET,
                        "TSL_BOOTSTRAP_ENABLED=true",
                        "TSL_BOOTSTRAP_SECRET=" + BOOTSTRAP_SECRET,
                        "TSL_IDENTITY_SERVICE_TOKEN=" + SERVICE_TOKEN,
                        "spring.kafka.bootstrap-servers=localhost:65535",
                        "spring.data.redis.host=localhost",
                        "spring.data.redis.port=65535",
                        "management.health.redis.enabled=false",
                        "management.health.kafka.enabled=false"
                )
                .run();

        String identityBaseUrl = baseUrl(identity);

        auth = new SpringApplicationBuilder(com.triminds.security.auth.SecurityAuthApplication.class)
                .sources(TestKeyConfiguration.class)
                .run(
                        "--server.port=0",
                        "--spring.config.name=integration-auth",
                        "--spring.application.name=security-auth",
                        "--spring.autoconfigure.exclude=org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration,org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration,org.springframework.boot.autoconfigure.flyway.FlywayAutoConfiguration",
                        "--IDENTITY_SERVICE_URL=" + identityBaseUrl,
                        "--TSL_IDENTITY_SERVICE_TOKEN=" + SERVICE_TOKEN,
                        "--triminds.auth.identity.base-url=" + identityBaseUrl,
                        "--triminds.auth.identity.service-token=" + SERVICE_TOKEN,
                        "--JWT_ISSUER=https://auth.integration.triminds.test",
                        "--triminds.auth.jwt.issuer=https://auth.integration.triminds.test",
                        "--spring.data.redis.host=localhost",
                        "--spring.data.redis.port=65535",
                        "--management.health.redis.enabled=false"
                );

        http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();

        waitForHealth(identityBaseUrl);
        waitForHealth(baseUrl(auth));
    }

    @AfterAll
    void stopServices() {
        if (auth != null) auth.close();
        if (identity != null) identity.close();
        if (POSTGRES.isRunning()) POSTGRES.stop();
    }

    @Test
    void bootstrapsRealIdentityThenAuthenticatesThroughRealAuthHttpBoundary() throws Exception {
        String identityBaseUrl = baseUrl(identity);
        String authBaseUrl = baseUrl(auth);

        HttpResponse<String> bootstrap = post(
                identityBaseUrl + "/api/v1/bootstrap",
                """
                {"tenantKey":"%s","tenantName":"Triminds E2E Tenant","username":"%s","email":"%s","password":"%s"}
                """.formatted(TENANT_KEY, USERNAME, EMAIL, PASSWORD),
                Map.of("X-TSL-Bootstrap-Secret", BOOTSTRAP_SECRET));

        assertEquals(201, bootstrap.statusCode(), bootstrap.body());
        tenantId = jsonString(bootstrap.body(), "tenantId");
        identityId = jsonString(bootstrap.body(), "adminIdentityId");
        assertNotNull(tenantId);
        assertNotNull(identityId);

        HttpResponse<String> login = post(
                authBaseUrl + "/auth/login",
                """
                {"tenantId":"%s","username":"%s","password":"%s"}
                """.formatted(tenantId, USERNAME, PASSWORD),
                Map.of());

        assertEquals(200, login.statusCode(), login.body());

        String accessToken = jsonString(login.body(), "accessToken");
        assertNotNull(accessToken);
        assertFalse(accessToken.isBlank());

        SignedJWT jwt = SignedJWT.parse(accessToken);
        assertEquals("RS256", jwt.getHeader().getAlgorithm().getName());
        assertEquals("triminds-jwt-test", jwt.getHeader().getKeyID());

        var claims = jwt.getJWTClaimsSet();
        assertEquals("https://auth.integration.triminds.test", claims.getIssuer());
        assertEquals(identityId, claims.getSubject());
        assertEquals(tenantId, claims.getStringClaim("tenant_id"));
        assertEquals(EMAIL, claims.getStringClaim("email"));
        assertEquals(1, claims.getStringListClaim("roles").size());
        assertEquals("ROLE_TENANT_ADMIN", claims.getStringListClaim("roles").getFirst());
        assertNotNull(claims.getJWTID());
        assertNotNull(claims.getIssueTime());
        assertNotNull(claims.getExpirationTime());

        assertTrue(jwt.verify(new com.nimbusds.jose.crypto.RSASSAVerifier((java.security.interfaces.RSAPublicKey) TestKeyConfiguration.RSA_KEY.getPublic())));

        HttpResponse<String> wrongTenant = post(
                authBaseUrl + "/auth/login",
                """
                {"tenantId":"%s","username":"%s","password":"%s"}
                """.formatted(UUID.randomUUID(), USERNAME, PASSWORD),
                Map.of());

        assertEquals(401, wrongTenant.statusCode(), wrongTenant.body());
    }

    private static String baseUrl(ConfigurableApplicationContext context) {
        assertInstanceOf(WebServerApplicationContext.class, context);
        int port = ((WebServerApplicationContext) context).getWebServer().getPort();
        return "http://localhost:" + port;
    }

    private static void waitForHealth(String baseUrl) throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/actuator/health"))
                .timeout(Duration.ofSeconds(2))
                .GET().build();
        for (int i = 0; i < 60; i++) {
            try {
                if (client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode() == 200) return;
            } catch (Exception ignored) {
            }
            Thread.sleep(250);
        }
        fail("Service did not become healthy: " + baseUrl);
    }

    private HttpResponse<String> post(String url, String body, Map<String, String> headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(builder::header);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String jsonString(String json, String key) {
        String marker = "\"" + key + "\":\"";
        int start = json.indexOf(marker);
        assertTrue(start >= 0, "Missing JSON field " + key + ": " + json);
        start += marker.length();
        int end = json.indexOf('\"', start);
        assertTrue(end >= start, "Malformed JSON field " + key + ": " + json);
        return json.substring(start, end);
    }

    @TestConfiguration
    static class TestKeyConfiguration {

        static final KeyPair RSA_KEY = generateKeyPair();
        private static final String KEY_ID = "triminds-jwt-test";

        @Bean
        @Primary
        KeyManagementPort testKeyManagement() {
            return new KeyManagementPort() {
                @Override public String getActiveKeyId() { return KEY_ID; }
                @Override public java.security.PublicKey getPublicKey(String keyId) {
                    return KEY_ID.equals(keyId) ? RSA_KEY.getPublic() : null;
                }
                @Override public Map<String, java.security.PublicKey> getAllValidPublicKeys() {
                    return Map.of(KEY_ID, RSA_KEY.getPublic());
                }
                @Override public void rotateKey(String newKeyId) {
                    throw new UnsupportedOperationException("rotation disabled in integration test");
                }
                @Override public String getJwksJson() {
                    try {
                        RSAKey jwk = new RSAKey.Builder((java.security.interfaces.RSAPublicKey) RSA_KEY.getPublic())
                                .keyID(KEY_ID)
                                .algorithm(JWSAlgorithm.RS256)
                                .build();
                        return new JWKSet(jwk).toString();
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                }
            };
        }

        @Bean
        @Primary
        SigningPort testSigning() {
            return new SigningPort() {
                @Override public String getActiveKeyId() { return KEY_ID; }
                @Override public byte[] sign(String signingInput) {
                    try {
                        JWSSigner signer = new RSASSASigner(RSA_KEY.getPrivate());
                        return signer.sign(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                        .keyID(KEY_ID)
                                        .type(com.nimbusds.jose.JOSEObjectType.JWT)
                                        .build(),
                                signingInput.getBytes(java.nio.charset.StandardCharsets.US_ASCII)
                        ).decode();
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                }
            };
        }

        @Bean
        @Primary
        RevocationStorePort testRevocationStore() {
            return new RevocationStorePort() {
                @Override public void blacklistJti(UUID jti, long ttlSeconds) {}
                @Override public void registerUserGlobalRevocation(UserId userId) {}
                @Override public boolean isJtiBlacklisted(UUID jti) { return false; }
            };
        }

        private static KeyPair generateKeyPair() {
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                return generator.generateKeyPair();
            } catch (Exception e) {
                throw new ExceptionInInitializerError(e);
            }
        }
    }
}
