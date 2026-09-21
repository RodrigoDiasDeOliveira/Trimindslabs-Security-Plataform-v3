import { AuditFinding, ServiceNode } from '../types/security';

export const INITIAL_AUDIT_FINDINGS: AuditFinding[] = [
  {
    id: 'SEC-001',
    title: 'Ephemeral/Local JWKS Private Key Storage Causes Token Verification Failures in Multi-Instance Deployments',
    module: 'security-auth',
    filePath: 'security-auth/src/main/resources/application.yml & JwtService.java',
    severity: 'CRITICAL',
    category: 'CRYPTOGRAPHY',
    cwe: 'CWE-321 / CWE-653',
    cvss: 8.8,
    description: 'The auth service generates and saves RSA keys to a local file `./data/auth-jwt.pem` by default. In containerized Kubernetes/Docker replicas with horizontal scaling, each pod generates a separate key pair. When a client authenticates against Pod A and forwards the JWT to the Gateway verifying against Pod B, validation fails with Invalid Signature.',
    impact: 'Intermittent authentication rejections across horizontally scaled clusters, split-brain token states, and service downtime.',
    vulnerableCode: `# application.yml (security-auth)
triminds:
  auth:
    jwt:
      issuer: \${JWT_ISSUER:https://triminds.com}
      key-store-path: \${JWT_KEY_PATH:./data/auth-jwt.pem} # Insecure local pod file`,
    remediatedCode: `# application-prod.yml (security-auth)
triminds:
  auth:
    jwt:
      issuer: \${JWT_ISSUER:https://auth.triminds.internal}
      key-source: VAULT # Or AWS_KMS / GCP_SECRET_MANAGER
      vault:
        path: secret/data/triminds/jwt-rsa-key
        active-key-id: \${JWT_ACTIVE_KEY_ID:triminds-2026-v1}`,
    remediationExplanation: 'Migrate RSA private key management to HashiCorp Vault, AWS KMS, or GCP Secret Manager with automated key rotation (JWKS `kid` rollover) and distributed Redis-backed JWKS caching with short TTL.',
    isResolved: false,
    adrReference: 'ADR-0002: Spring Authorization Server & KMS Key Management'
  },
  {
    id: 'SEC-002',
    title: 'ThreadLocal Memory & Tenant Isolation Leak in Reactive Gateway & Async Event Processors',
    module: 'shared',
    filePath: 'shared/src/main/java/com/triminds/security/shared/tenant/TenantHolder.java',
    severity: 'CRITICAL',
    category: 'DATA_ISOLATION',
    cwe: 'CWE-404 / CWE-488',
    cvss: 8.6,
    description: 'TenantHolder uses standard Java `ThreadLocal<TenantContext>`. In Spring Cloud Gateway (Netty WebFlux) and asynchronous thread pools, threads are reused across requests from different tenants. If an exception occurs before `TenantHolder.clear()` or across non-blocking Mono/Flux switches, tenant context leaks into subsequent transactions.',
    impact: 'Cross-tenant data pollution, unauthorized access across tenant boundaries (BOLA/IDOR), and intermittent authorization anomalies.',
    vulnerableCode: `// shared/TenantHolder.java
public final class TenantHolder {
    private static final ThreadLocal<TenantContext> CTX = new ThreadLocal<>();
    public static void set(TenantContext context) { CTX.set(context); }
    public static TenantContext get() { return CTX.get(); }
    public static void clear() { CTX.remove(); }
}`,
    remediatedCode: `// shared/TenantHolder.java (Hardened for Reactive & MVC)
public final class TenantHolder {
    public static final String CONTEXT_KEY = "TRIMINDS_TENANT_CTX";
    private static final ScopedValue<TenantContext> SCOPED_CTX = ScopedValue.newInstance();
    private static final ThreadLocal<TenantContext> CTX = new ThreadLocal<>();

    // Reactive Context propagation
    public static Function<Context, Context> withTenant(TenantContext tenant) {
        return context -> context.put(CONTEXT_KEY, tenant);
    }
    
    public static Mono<TenantContext> currentReactive() {
        return Mono.deferContextual(ctx -> 
            ctx.hasKey(CONTEXT_KEY) 
                ? Mono.just(ctx.get(CONTEXT_KEY))
                : Mono.empty()
        );
    }
}`,
    remediationExplanation: 'Adopt Java 21 ScopedValue for synchronous boundary isolation and Reactor Context (`deferContextual`) for WebFlux / Gateway pipelines, ensuring deterministic thread-safe multi-tenant isolation.',
    isResolved: false,
    adrReference: 'ADR-0008: Multi-Tenant Security Architecture'
  },
  {
    id: 'SEC-003',
    title: 'Flyway Disabled & Insecure `ddl-auto: update` in Production Identity Service Configuration',
    module: 'security-identity',
    filePath: 'security-identity/src/main/resources/application.yml',
    severity: 'HIGH',
    category: 'DEVOPS_CONFIG',
    cwe: 'CWE-1188',
    cvss: 7.4,
    description: 'The identity service has Flyway migrations disabled (`flyway.enabled: false`) while Hibernate is set to `ddl-auto: update`. In a production environment with concurrent service startup, Hibernate auto-update can corrupt database schema indexes, cause table locks, and destroy data consistency.',
    impact: 'Production database schema drift, unindexed critical foreign keys leading to latency spikes, and accidental schema modification.',
    vulnerableCode: `# security-identity application.yml
spring:
  jpa:
    hibernate:
      ddl-auto: update # Dangerous in production!
  flyway:
    enabled: false # Migrations bypassed`,
    remediatedCode: `# security-identity application-prod.yml
spring:
  jpa:
    hibernate:
      ddl-auto: validate # Strict validation only
  flyway:
    enabled: true
    baseline-on-migrate: true
    locations: classpath:db/migration
    table: flyway_schema_history_identity`,
    remediationExplanation: 'Enforce `ddl-auto: validate` across all microservices in production profiles and execute idempotent Flyway versioned SQL scripts (`V1__init_identity.sql`, `V2__add_mfa_factors.sql`).',
    isResolved: false,
    adrReference: 'ADR-0006: Persistence Strategy & Flyway Schema Governance'
  },
  {
    id: 'SEC-004',
    title: 'Missing Anti-Replay & Brute-Force Rate Limiting on TOTP / MFA Verification',
    module: 'security-identity',
    filePath: 'security-identity/src/main/java/com/triminds/security/identity/domain/MfaFactor.java',
    severity: 'HIGH',
    category: 'AUTHENTICATION',
    cwe: 'CWE-307 / CWE-294',
    cvss: 7.8,
    description: 'TOTP validation calculates the 6-digit code for the current time-step window (30s) but does not record the last consumed code timestamp in Redis. An attacker intercepting a valid OTP within its 30s-90s drift window can replay it. Furthermore, lack of per-identity attempt throttling enables brute-force of 6-digit PINs.',
    impact: 'MFA bypass via replay attack and susceptibility to online brute-force guessing.',
    vulnerableCode: `// MfaFactor.java
public boolean verifyTotp(String code) {
    long currentWindow = System.currentTimeMillis() / 30000;
    return generateCode(secret, currentWindow).equals(code); // Replay allowed in window!
}`,
    remediatedCode: `// MfaFactor.java (With Redis replay cache & attempt counter)
public boolean verifyTotp(String code, RedisMfaPort redis, UUID identityId) {
    long currentWindow = System.currentTimeMillis() / 30000;
    String replayKey = "mfa:consumed:" + identityId + ":" + currentWindow;
    
    if (redis.exists(replayKey)) {
        throw new SecurityReplayException("MFA Token has already been consumed");
    }
    
    boolean valid = checkTotpWithDrift(secret, code, currentWindow, 1);
    if (valid) {
        redis.setex(replayKey, 90, "1"); // Invalidate across entire drift window
        redis.delete("mfa:attempts:" + identityId);
    } else {
        redis.incrementAttempts(identityId, 5, Duration.ofMinutes(15));
    }
    return valid;
}`,
    remediationExplanation: 'Store consumed TOTP window timestamps in Redis with a 90-second TTL and lock the MFA factor after 5 consecutive failed attempts.',
    isResolved: false,
    adrReference: 'ADR-0002 & ADR-0004: Adaptive Risk & MFA Security Policy'
  },
  {
    id: 'SEC-005',
    title: 'Missing Token Revocation & JTI Blacklist Check in Gateway Access Control Filter',
    module: 'security-gateway',
    filePath: 'security-gateway/src/main/java/com/triminds/security/gateway/filter/AccessControlFilter.java',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    cwe: 'CWE-613',
    cvss: 7.6,
    description: 'The Gateway validates JWT cryptographically against JWKS, but fails to check the Redis-backed Token Revocation Blacklist (`jti` or user logout timestamp). If an administrator revokes a compromised user session or changes user privileges, the stolen JWT remains valid until expiration (15-60 min).',
    impact: 'Delayed revocation of compromised credentials and continued unauthorized API access after security incidents.',
    vulnerableCode: `// AccessControlFilter.java
// Validates signature via NimbusJwtDecoder, but never inspects Revocation Store
return chain.filter(exchange);`,
    remediatedCode: `// AccessControlFilter.java (Hardened with Reactive Redis Blacklist)
public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    return ReactiveSecurityContextHolder.getContext()
        .map(SecurityContext::getAuthentication)
        .cast(JwtAuthenticationToken.class)
        .flatMap(token -> {
            String jti = token.getToken().getId();
            String userId = token.getToken().getSubject();
            Instant issuedAt = token.getToken().getIssuedAt();
            
            return tokenRevocationService.isRevoked(jti, userId, issuedAt)
                .flatMap(isRevoked -> {
                    if (isRevoked) {
                        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                        return exchange.getResponse().setComplete();
                    }
                    return chain.filter(exchange);
                });
        });
}`,
    remediationExplanation: 'Introduce an asynchronous, low-latency Redis JTI/User-Revocation blacklist check in the Spring Cloud Gateway global filter chain.',
    isResolved: false,
    adrReference: 'ADR-0002: Token Lifecycle & Session Revocation'
  },
  {
    id: 'SEC-006',
    title: 'Stale Policy Cache Invalidation in Open Policy Agent (OPA) Integration',
    module: 'security-policy-engine',
    filePath: 'security-policy-engine/src/main/java/com/triminds/security/policy/infrastructure/cache/DecisionCache.java',
    severity: 'MEDIUM',
    category: 'RESILIENCE',
    cwe: 'CWE-613',
    cvss: 6.9,
    description: 'DecisionCache caches OPA PBAC evaluation responses in Redis with a 30s TTL. When a policy rule or role assignment is modified in the admin console, existing cache entries are not actively invalidated, causing up to 30 seconds of authorization desynchronization during privilege demotion.',
    impact: 'Revoked access rights remain active for up to 30 seconds after administrative revocation.',
    vulnerableCode: `// DecisionCache.java
public void cache(String key, PolicyDecision decision) {
    redis.opsForValue().set(key, decision, 30, TimeUnit.SECONDS);
    // No pub/sub eviction mechanism on policy update!
}`,
    remediatedCode: `// DecisionCache.java (With Kafka Event-Driven Invalidation)
@KafkaListener(topics = SecurityTopics.POLICY_UPDATED)
public void onPolicyUpdated(PolicyEvent event) {
    // Invalidate all tenant-specific cached decision keys
    redis.keys("decision:" + event.tenantId() + ":*")
         .forEach(redis::delete);
    log.info("Evicted cached OPA decisions for tenant: {}", event.tenantId());
}`,
    remediationExplanation: 'Connect policy change events (`PolicyUpdatedEvent`, `RoleRevokedEvent`) from Kafka to a Redis pattern-eviction listener.',
    isResolved: false,
    adrReference: 'ADR-0003: OPA Policy Engine & Cache Coherence'
  },
  {
    id: 'SEC-007',
    title: 'Audit Hash-Chain Sequence Race Condition Under Concurrent Transactions',
    module: 'security-audit',
    filePath: 'security-audit/src/main/java/com/triminds/security/audit/application/service/HashChainAuditService.java',
    severity: 'MEDIUM',
    category: 'CRYPTOGRAPHY',
    cwe: 'CWE-362',
    cvss: 6.5,
    description: 'In `HashChainAuditService`, `lastFor(tenantId)` reads the last sequence number and entry hash, calculates the next SHA-256 hash, and inserts the record. When two concurrent requests arrive simultaneously for the same tenant, both read the same `prevHash`, causing a fork in the cryptographic chain or unique constraint violation.',
    impact: 'Hash-chain integrity failure, broken tamper-evidence validation, and intermittent 500 error spikes.',
    vulnerableCode: `// HashChainAuditService.java
@Transactional
public void append(UUID tenantId, String type, Instant occurredAt, String payloadJson) {
    var last = repo.lastFor(tenantId); // Non-locking read!
    String prev = last.map(AuditEntry::entryHash).orElse("GENESIS");
    long seq = last.map(AuditEntry::sequence).orElse(0L) + 1;
    String hash = sha256(prev + "|" + tenantId + "|" + type + "|" + payloadJson + "|" + seq);
    repo.append(new AuditEntry(...));
}`,
    remediatedCode: `// HashChainAuditService.java (Pessimistic Row Lock on Tenant Sequence)
@Transactional
public void append(UUID tenantId, String type, Instant occurredAt, String payloadJson) {
    // Acquire row-level lock on tenant audit state or use Redis distributed lock
    TenantAuditLock lock = repo.lockTenantSequence(tenantId);
    String prev = lock.getLastHash();
    long seq = lock.getNextSequence();
    String hash = sha256(prev + "|" + tenantId + "|" + type + "|" + payloadJson + "|" + seq);
    
    repo.append(new AuditEntry(UUID.randomUUID(), tenantId, type, occurredAt, payloadJson, prev, hash, seq));
    repo.updateTenantSequence(tenantId, hash, seq);
}`,
    remediationExplanation: 'Use explicit row-level locking (`SELECT ... FOR UPDATE`) or a tenant-scoped atomic Redis sequencer to guarantee strictly monotonic hash-chain progression.',
    isResolved: false,
    adrReference: 'ADR-0007: Immutable Audit Architecture'
  },
  {
    id: 'SEC-008',
    title: 'Unauthenticated Request Rate Limiting Fallback Vulnerability in Gateway',
    module: 'security-gateway',
    filePath: 'security-gateway/src/main/resources/application.yml & GatewayConfig.java',
    severity: 'MEDIUM',
    category: 'RESILIENCE',
    cwe: 'CWE-770',
    cvss: 6.8,
    description: 'The Gateway rate limiter relies on a `@userKeyResolver` that extracts the user identity from the JWT. For unauthenticated public endpoints (such as `/auth/login`, `/auth/refresh`, or health endpoints), the resolver returned null or a static global key, collapsing all anonymous clients into a single bucket and enabling DoS or brute-force attacks.',
    impact: 'Denial of Service for legitimate users due to shared anonymous rate limit exhaustion, and inability to throttle password spraying attacks.',
    vulnerableCode: `// GatewayConfig.java
@Bean
public KeyResolver userKeyResolver() {
    return exchange -> exchange.getPrincipal()
        .map(Principal::getName)
        .defaultIfEmpty("ANONYMOUS"); // Insecure global fallback!
}`,
    remediatedCode: `// GatewayConfig.java (Hardened IP + Tenant + User Multi-Tier Resolver)
@Bean
public KeyResolver robustKeyResolver() {
    return exchange -> {
        String clientIp = resolveRealClientIp(exchange);
        return exchange.getPrincipal()
            .map(p -> "user:" + p.getName())
            .switchIfEmpty(Mono.just("ip:" + clientIp));
    };
}`,
    remediationExplanation: 'Resolve rate limiting keys hierarchically: Authenticated `user:{id}`, fallback to `ip:{client_ip}` using proxy-safe `X-Forwarded-For` validation.',
    isResolved: false,
    adrReference: 'ADR-0001: Gateway Edge Defense & Token Bucket Policy'
  }
];

export const TOPOLOGY_SERVICES: ServiceNode[] = [
  {
    id: 'gateway',
    name: 'Security Gateway',
    module: 'security-gateway',
    port: 8080,
    status: 'HEALTHY',
    description: 'Edge API Gateway with token verification, rate limiting, and route propagation',
    latencyMs: 3.8,
    memoryMb: 240,
    requestsPerSec: 1420,
    dependencies: ['auth', 'access', 'policy', 'risk', 'audit', 'redis'],
    techStack: ['Spring Cloud Gateway', 'Netty', 'WebFlux', 'OAuth2 Resource Server']
  },
  {
    id: 'auth',
    name: 'Security Auth',
    module: 'security-auth',
    port: 8082,
    status: 'HEALTHY',
    description: 'OAuth2 Authorization Server, JWKS provider, RSA key management, token minting',
    latencyMs: 12.4,
    memoryMb: 310,
    requestsPerSec: 320,
    dependencies: ['identity', 'redis', 'postgres'],
    techStack: ['Spring Auth Server', 'RS256/ES256', 'Redis', 'PostgreSQL']
  },
  {
    id: 'identity',
    name: 'Security Identity',
    module: 'security-identity',
    port: 8081,
    status: 'HEALTHY',
    description: 'Identity lifecycle, multi-factor authentication (TOTP/WebAuthn), credential hashing',
    latencyMs: 8.5,
    memoryMb: 280,
    requestsPerSec: 210,
    dependencies: ['postgres', 'kafka', 'redis'],
    techStack: ['Spring Boot 3', 'Argon2id', 'Spring Data JPA', 'Kafka']
  },
  {
    id: 'access',
    name: 'Security Access Control',
    module: 'security-access-control',
    port: 8083,
    status: 'HEALTHY',
    description: 'Fine-grained RBAC & ABAC evaluation engine, role hierarchies, dynamic permissions',
    latencyMs: 4.2,
    memoryMb: 195,
    requestsPerSec: 1100,
    dependencies: ['policy', 'redis', 'postgres'],
    techStack: ['Hexagonal Architecture', 'Redis Cache', 'Spring Boot 3']
  },
  {
    id: 'policy',
    name: 'Security Policy Engine',
    module: 'security-policy-engine',
    port: 8084,
    status: 'HEALTHY',
    description: 'PBAC Policy management and Open Policy Agent (OPA) high-performance evaluation',
    latencyMs: 2.9,
    memoryMb: 180,
    requestsPerSec: 2400,
    dependencies: ['opa', 'redis', 'postgres'],
    techStack: ['Open Policy Agent', 'Rego', 'Redis Cache']
  },
  {
    id: 'risk',
    name: 'Security Risk Engine',
    module: 'security-risk-engine',
    port: 8086,
    status: 'HEALTHY',
    description: 'Adaptive risk scoring, geo-velocity anomaly detection, impossible travel analysis',
    latencyMs: 5.1,
    memoryMb: 210,
    requestsPerSec: 850,
    dependencies: ['redis', 'kafka'],
    techStack: ['Heuristics ML', 'GeoIP', 'Redis TimeSeries', 'Kafka']
  },
  {
    id: 'audit',
    name: 'Security Audit',
    module: 'security-audit',
    port: 8088,
    status: 'HEALTHY',
    description: 'Tamper-evident immutable audit trails with SHA-256 Merkle hash-chaining',
    latencyMs: 6.4,
    memoryMb: 260,
    requestsPerSec: 1650,
    dependencies: ['postgres', 'kafka'],
    techStack: ['SHA-256 Hash Chain', 'Spring Data JPA', 'Kafka Consumer']
  },
  {
    id: 'intelligence',
    name: 'Security Intelligence',
    module: 'security-intelligence',
    port: 8087,
    status: 'HEALTHY',
    description: 'SIEM analytics, anomaly detection, threat feeds, and automated mitigation rules',
    latencyMs: 14.8,
    memoryMb: 340,
    requestsPerSec: 420,
    dependencies: ['kafka', 'redis'],
    techStack: ['Kafka Streams', 'Prometheus', 'Anomaly Detection']
  }
];
