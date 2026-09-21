package com.triminds.security.identity.infrastructure.adapter.in.web;
import com.triminds.security.identity.domain.port.in.SecureBootstrapUseCase;
import com.triminds.security.shared.domain.Result;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.Map;
@RestController @RequestMapping("/api/v1/bootstrap")
public class BootstrapController {
 private final SecureBootstrapUseCase useCase; public BootstrapController(SecureBootstrapUseCase useCase){this.useCase=useCase;}
 public record BootstrapRequest(@NotBlank @Size(max=100) String tenantKey,@NotBlank @Size(max=200) String tenantName,@NotBlank @Size(max=100) String username,@NotBlank @Email @Size(max=255) String email,@NotBlank @Size(min=12,max=200) String password){}
 @PostMapping public ResponseEntity<?> bootstrap(@RequestHeader(value="X-TSL-Bootstrap-Secret",required=false) String secret,@Valid @RequestBody BootstrapRequest r){
  Result<SecureBootstrapUseCase.BootstrapResult,String> result=useCase.bootstrap(secret,r.tenantKey(),r.tenantName(),r.username(),r.email(),r.password());
  if(result.isSuccess()){var v=result.getValue().orElseThrow();return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("tenantId",v.tenantId().toString(),"adminIdentityId",v.adminIdentity().getId().toString(),"role","ROLE_TENANT_ADMIN","status","BOOTSTRAPPED"));}
  String e=result.getError().orElse("BOOTSTRAP_FAILED"); HttpStatus s=switch(e){case "BOOTSTRAP_DISABLED","BOOTSTRAP_NOT_CONFIGURED","BOOTSTRAP_ALREADY_CONSUMED","TENANT_ALREADY_EXISTS","IDENTITY_STORE_NOT_EMPTY"->HttpStatus.CONFLICT;case "INVALID_BOOTSTRAP_CREDENTIAL"->HttpStatus.UNAUTHORIZED;default->HttpStatus.BAD_REQUEST;}; return ResponseEntity.status(s).body(Map.of("error",e));
 }
}
