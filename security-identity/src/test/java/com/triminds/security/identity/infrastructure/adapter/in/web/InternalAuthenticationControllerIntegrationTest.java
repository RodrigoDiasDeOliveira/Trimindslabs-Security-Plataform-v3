package com.triminds.security.identity.infrastructure.adapter.in.web;

import com.triminds.security.identity.domain.port.in.VerifyCredentialsUseCase;
import com.triminds.security.identity.domain.port.in.VerifyMfaUseCase;
import com.triminds.security.shared.domain.Result;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class InternalAuthenticationControllerIntegrationTest {

    private static final String SERVICE_TOKEN = "integration-service-token";

    @Test
    void rejectsMissingServiceTokenBeforeCredentialVerification() throws Exception {
        VerifyCredentialsUseCase credentials = mock(VerifyCredentialsUseCase.class);
        VerifyMfaUseCase mfa = mock(VerifyMfaUseCase.class);
        InternalAuthenticationController controller =
                new InternalAuthenticationController(credentials, mfa, SERVICE_TOKEN);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/internal/v1/authentication/verify")
                        .contentType("application/json")
                        .content("""
                                {"tenantId":"11111111-1111-1111-1111-111111111111",
                                 "username":"admin",
                                 "password":"StrongBootstrapPassword!2026"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("SERVICE_AUTHENTICATION_FAILED"));

        verifyNoInteractions(credentials);
    }

    @Test
    void validServiceTokenReachesCredentialVerificationUseCase() throws Exception {
        VerifyCredentialsUseCase credentials = mock(VerifyCredentialsUseCase.class);
        VerifyMfaUseCase mfa = mock(VerifyMfaUseCase.class);
        when(credentials.verifyCredentials(any(), eq("admin"), eq("StrongBootstrapPassword!2026")))
                .thenReturn(Result.success(new VerifyCredentialsUseCase.VerifiedIdentity(
                        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "33333333-3333-3333-3333-333333333333",
                        "11111111-1111-1111-1111-111111111111",
                        "admin@acme.example",
                        Set.of("ROLE_TENANT_ADMIN"),
                        false)));

        InternalAuthenticationController controller =
                new InternalAuthenticationController(credentials, mfa, SERVICE_TOKEN);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/internal/v1/authentication/verify")
                        .header("X-TSL-Service-Token", SERVICE_TOKEN)
                        .contentType("application/json")
                        .content("""
                                {"tenantId":"11111111-1111-1111-1111-111111111111",
                                 "username":"admin",
                                 "password":"StrongBootstrapPassword!2026"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"))
                .andExpect(jsonPath("$.tenantId").value("11111111-1111-1111-1111-111111111111"))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_TENANT_ADMIN"));

        verify(credentials).verifyCredentials(any(), eq("admin"), eq("StrongBootstrapPassword!2026"));
    }

    @Test
    void rejectsWrongServiceTokenBeforeCredentialVerification() throws Exception {
        VerifyCredentialsUseCase credentials = mock(VerifyCredentialsUseCase.class);
        VerifyMfaUseCase mfa = mock(VerifyMfaUseCase.class);
        InternalAuthenticationController controller =
                new InternalAuthenticationController(credentials, mfa, SERVICE_TOKEN);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();

        mvc.perform(post("/internal/v1/authentication/verify")
                        .header("X-TSL-Service-Token", "wrong-token")
                        .contentType("application/json")
                        .content("""
                                {"tenantId":"11111111-1111-1111-1111-111111111111",
                                 "username":"admin",
                                 "password":"StrongBootstrapPassword!2026"}
                                """))
                .andExpect(status().isUnauthorized());

        verifyNoInteractions(credentials);
    }
}
