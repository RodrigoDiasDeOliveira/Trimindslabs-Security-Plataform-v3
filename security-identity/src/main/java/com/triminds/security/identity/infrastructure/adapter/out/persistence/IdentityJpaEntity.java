package com.triminds.security.identity.infrastructure.adapter.out.persistence;
import jakarta.persistence.*; import java.time.Instant; import java.util.HashSet; import java.util.Set; import java.util.UUID;
@Entity @Table(name="identities")
public class IdentityJpaEntity {
@Id private UUID id; @Column(name="organization_id",nullable=false) private UUID organizationId; @Column(name="tenant_id") private UUID tenantId; @Column(name="full_name",length=255) private String fullName;
@Column(nullable=false,length=100) private String username; @Column(nullable=false,length=255) private String email; @Column(name="password_hash",nullable=false,length=255) private String passwordHash;
@Column(nullable=false,length=30) private String status; @Column(name="failed_login_attempts",nullable=false) private int failedLoginAttempts; @Column(name="locked_until") private Instant lockedUntil;
@ElementCollection(fetch=FetchType.EAGER) @CollectionTable(name="identity_roles",joinColumns=@JoinColumn(name="identity_id")) @Column(name="role_name",nullable=false,length=50) private Set<String> roles=new HashSet<>();
@Column(name="password_reset_token",length=255) private String passwordResetToken; @Column(name="password_reset_expires_at") private Instant passwordResetExpiresAt;
@Column(name="created_at",nullable=false) private Instant createdAt; @Column(name="updated_at",nullable=false) private Instant updatedAt;
public IdentityJpaEntity(){} public UUID getId(){return id;} public void setId(UUID v){id=v;} public UUID getOrganizationId(){return organizationId;} public void setOrganizationId(UUID v){organizationId=v;} public UUID getTenantId(){return tenantId;} public void setTenantId(UUID v){tenantId=v;}
public String getFullName(){return fullName;} public void setFullName(String v){fullName=v;} public String getUsername(){return username;} public void setUsername(String v){username=v;}
public String getEmail(){return email;} public void setEmail(String v){email=v;} public String getPasswordHash(){return passwordHash;} public void setPasswordHash(String v){passwordHash=v;}
public String getStatus(){return status;} public void setStatus(String v){status=v;} public int getFailedLoginAttempts(){return failedLoginAttempts;} public void setFailedLoginAttempts(int v){failedLoginAttempts=v;}
public Instant getLockedUntil(){return lockedUntil;} public void setLockedUntil(Instant v){lockedUntil=v;} public Set<String> getRoles(){return roles;} public void setRoles(Set<String> v){roles=v==null?new HashSet<>():new HashSet<>(v);}
public String getPasswordResetToken(){return passwordResetToken;} public void setPasswordResetToken(String v){passwordResetToken=v;} public Instant getPasswordResetExpiresAt(){return passwordResetExpiresAt;} public void setPasswordResetExpiresAt(Instant v){passwordResetExpiresAt=v;}
public Instant getCreatedAt(){return createdAt;} public void setCreatedAt(Instant v){createdAt=v;} public Instant getUpdatedAt(){return updatedAt;} public void setUpdatedAt(Instant v){updatedAt=v;}
}