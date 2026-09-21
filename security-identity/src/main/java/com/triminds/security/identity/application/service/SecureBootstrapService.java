package com.triminds.security.identity.application.service;
import com.triminds.security.identity.domain.model.Identity;
import com.triminds.security.identity.domain.port.in.SecureBootstrapUseCase;
import com.triminds.security.identity.domain.port.out.BootstrapRepositoryPort;
import com.triminds.security.identity.domain.port.out.IdentityRepositoryPort;
import com.triminds.security.identity.domain.port.out.PasswordEncoderPort;
import com.triminds.security.shared.domain.Result;
import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Set;
import java.util.UUID;
@Service
public class SecureBootstrapService implements SecureBootstrapUseCase {
 private final BootstrapRepositoryPort bootstrapRepository; private final IdentityRepositoryPort identityRepository; private final PasswordEncoderPort passwordEncoder; private final boolean enabled; private final String configuredSecret;
 public SecureBootstrapService(BootstrapRepositoryPort b,IdentityRepositoryPort i,PasswordEncoderPort p,@Value("$"+"{triminds.identity.bootstrap.enabled:false}") boolean e,@Value("$"+"{triminds.identity.bootstrap.secret:}") String s){bootstrapRepository=b;identityRepository=i;passwordEncoder=p;enabled=e;configuredSecret=s;}
 @Override @Transactional
 public Result<BootstrapResult,String> bootstrap(String secret,String tenantKey,String tenantName,String username,String email,String password){
  if(!enabled)return Result.failure("BOOTSTRAP_DISABLED"); if(configuredSecret==null||configuredSecret.isBlank())return Result.failure("BOOTSTRAP_NOT_CONFIGURED");
  if(secret==null||!MessageDigest.isEqual(configuredSecret.getBytes(StandardCharsets.UTF_8),secret.getBytes(StandardCharsets.UTF_8)))return Result.failure("INVALID_BOOTSTRAP_CREDENTIAL");
  if(tenantKey==null||!tenantKey.matches("[a-z0-9][a-z0-9-]{2,99}"))return Result.failure("INVALID_TENANT_KEY");
  if(tenantName==null||tenantName.isBlank()||tenantName.length()>200)return Result.failure("INVALID_TENANT_NAME");
  if(username==null||username.isBlank()||username.length()>100)return Result.failure("INVALID_USERNAME");
  if(email==null||email.isBlank()||email.length()>255)return Result.failure("INVALID_EMAIL");
  if(password==null||password.length()<12)return Result.failure("WEAK_BOOTSTRAP_PASSWORD");
  BootstrapRepositoryPort.BootstrapState state=bootstrapRepository.lockState().orElseThrow(); if(state.consumed())return Result.failure("BOOTSTRAP_ALREADY_CONSUMED"); if(bootstrapRepository.hasExistingIdentities())return Result.failure("IDENTITY_STORE_NOT_EMPTY");
  UUID tenantId=bootstrapRepository.createTenant(tenantKey,tenantName);
  Identity admin=Identity.create(TenantId.of(tenantId.toString()),username,email,passwordEncoder.encode(password),Set.of(SecurityRole.TENANT_ADMIN));
  Identity saved=identityRepository.save(admin); bootstrapRepository.consume(tenantId,saved.getId().value()); return Result.success(new BootstrapResult(tenantId,saved));
 }
}
