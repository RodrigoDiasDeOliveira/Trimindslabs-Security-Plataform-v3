package com.triminds.security.identity.domain.port.in;
import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.shared.domain.Result;
import java.util.UUID;
public interface SecureBootstrapUseCase {
 Result<BootstrapResult,String> bootstrap(String secret,String tenantKey,String tenantName,String username,String email,String password);
 record BootstrapResult(UUID tenantId,Identity adminIdentity) {}
}
