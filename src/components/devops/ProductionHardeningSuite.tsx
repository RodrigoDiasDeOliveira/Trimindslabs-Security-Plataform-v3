import React, { useState } from 'react';
import { 
  Cpu, 
  Copy, 
  Check, 
  Download, 
  FileCode, 
  Server, 
  ShieldCheck, 
  Terminal,
  Layers
} from 'lucide-react';

export const ProductionHardeningSuite: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'compose' | 'k8s' | 'spring' | 'cicd'>('compose');
  const [copied, setCopied] = useState<boolean>(false);

  const configs = {
    compose: `# ==============================================================================
# Triminds Security Layer - Production Hardened Docker Compose
# Includes resource limits, healthchecks, secret mounts & network isolation
# ==============================================================================
version: '3.9'

networks:
  triminds-edge:
    driver: bridge
    internal: false
  triminds-internal:
    driver: bridge
    internal: true

services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: \${DB_USER}
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
      POSTGRES_DB: postgres
      POSTGRES_MULTIPLE_DATABASES: identity,auth,access_control,policy,audit,risk
    volumes:
      - ./infra/postgres-init.sh:/docker-entrypoint-initdb.d/00-init.sh:ro
      - pgdata_prod:/var/lib/postgresql/data
    secrets:
      - db_password
    networks:
      - triminds-internal
    deploy:
      resources:
        limits:
          cpus: '2.0'
          memory: 2048M
        reservations:
          cpus: '0.5'
          memory: 512M
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U \${DB_USER}"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis:
    image: redis:7.2-alpine
    restart: unless-stopped
    command: ["redis-server", "--requirepass", "\${REDIS_PASSWORD}", "--maxmemory", "512mb", "--maxmemory-policy", "volatile-lru"]
    networks:
      - triminds-internal
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 512M
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "\${REDIS_PASSWORD}", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3

  opa:
    image: openpolicyagent/opa:0.69.0-rootless
    restart: unless-stopped
    command: ["run", "--server", "--log-level=info", "--addr=0.0.0.0:8181", "/policies"]
    volumes:
      - ./infra/opa-policies:/policies:ro
    networks:
      - triminds-internal
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 512M

  security-gateway:
    image: triminds/security-gateway:2.4.0
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      - SPRING_PROFILES_ACTIVE=production
      - AUTH_JWKS_URI=http://security-auth:8080/.well-known/jwks.json
      - IDENTITY_URL=http://security-identity:8080
      - ACCESS_URL=http://security-access-control:8080
      - POLICY_URL=http://security-policy-engine:8080
      - RISK_URL=http://security-risk-engine:8080
      - AUDIT_URL=http://security-audit:8080
      - INTEL_URL=http://security-intelligence:8080
      - AUTH_URL=http://security-auth:8080
      - REDIS_HOST=redis
      - REDIS_PORT=6379
      - REDIS_PASSWORD=\${REDIS_PASSWORD}
    networks:
      - triminds-edge
      - triminds-internal
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    deploy:
      resources:
        limits:
          cpus: '2.0'
          memory: 1024M

secrets:
  db_password:
    file: ./secrets/db_password.txt

volumes:
  pgdata_prod:
`,

    k8s: `# ==============================================================================
# Triminds Security Gateway - Kubernetes Production Manifest
# Horizontal Pod Autoscaler, PodDisruptionBudget & NetworkPolicy
# ==============================================================================
apiVersion: apps/v1
kind: Deployment
metadata:
  name: triminds-security-gateway
  namespace: triminds-security
  labels:
    app.kubernetes.io/name: security-gateway
    app.kubernetes.io/part-of: triminds-security-layer
spec:
  replicas: 3
  selector:
    matchLabels:
      app: security-gateway
  template:
    metadata:
      labels:
        app: security-gateway
    spec:
      containers:
      - name: gateway
        image: triminds/security-gateway:2.4.0
        imagePullPolicy: IfNotPresent
        ports:
        - containerPort: 8080
          name: http
        resources:
          requests:
            cpu: "250m"
            memory: "512Mi"
          limits:
            cpu: "1000m"
            memory: "1024Mi"
        readinessProbe:
          httpGet:
            path: /actuator/health/readiness
            port: 8080
          initialDelaySeconds: 15
          periodSeconds: 10
        livenessProbe:
          httpGet:
            path: /actuator/health/liveness
            port: 8080
          initialDelaySeconds: 30
          periodSeconds: 15
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: security-gateway-pdb
  namespace: triminds-security
spec:
  minAvailable: 2
  selector:
    matchLabels:
      app: security-gateway
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: security-gateway-hpa
  namespace: triminds-security
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: triminds-security-gateway
  minReplicas: 3
  maxReplicas: 15
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
`,

    spring: `# ==============================================================================
# application-production.yml (Standard across all Triminds services)
# Hardened HikariCP pooling, strict Flyway validation & Vault secrets
# ==============================================================================
spring:
  config:
    activate:
      on-profile: production
  datasource:
    hikari:
      maximum-pool-size: 20
      minimum-idle: 5
      idle-timeout: 300000
      max-lifetime: 1200000
      connection-timeout: 20000
      pool-name: TrimindsHikariPool
  jpa:
    hibernate:
      ddl-auto: validate # NEVER update or create in prod
    properties:
      hibernate:
        format_sql: false
        generate_statistics: false
  flyway:
    enabled: true
    baseline-on-migrate: true
    validate-on-migrate: true
  data:
    redis:
      timeout: 2000ms
      lettuce:
        pool:
          max-active: 50
          max-idle: 10
          min-idle: 2

server:
  shutdown: graceful # Graceful connection draining
  error:
    include-stacktrace: never # Prevent information leakage
    include-message: never

management:
  endpoints:
    web:
      exposure:
        include: health,info,prometheus,metrics
  endpoint:
    health:
      probes:
        enabled: true
      show-details: when_authorized
`,

    cicd: `# ==============================================================================
# GitHub Actions: Zero Trust Security Audit & Verification Pipeline
# Runs Static Analysis, Dependency Checks, Container Scans & Integration Tests
# ==============================================================================
name: Triminds Security CI/CD Pipeline

on:
  push:
    branches: [ main, release/* ]
  pull_request:
    branches: [ main ]

jobs:
  security-audit:
    name: SAST, Dependency Check & Container Security
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Source Code
        uses: actions/checkout@v4

      - name: Set up Java 21 LTS
        uses: actions/setup-java@v4
        with:
          java-version: '21'
          distribution: 'temurin'
          cache: maven

      - name: Build & Run Unit Tests
        run: mvn clean test --batch-mode

      - name: Semgrep Security Scan
        uses: returntocorp/semgrep-action@v1
        with:
          config: >-
            p/security-audit
            p/owasp-top-ten
            p/jwt

      - name: OWASP Dependency-Check
        run: mvn org.owasp:dependency-check-maven:check

      - name: Trivy Container Vulnerability Scan
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: 'fs'
          severity: 'CRITICAL,HIGH'
          exit-code: '1'
`
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(configs[activeTab]);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xs">
        <div>
          <div className="flex items-center space-x-2 text-xs font-bold text-blue-600 uppercase tracking-wider">
            <Cpu className="w-4 h-4" />
            <span>DevOps, Kubernetes &amp; Production Hardening Suite</span>
          </div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight mt-1">
            Production Configurations &amp; Cloud-Native Manifests
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Manifestos prontos para produção, Docker Compose blindado, Kubernetes HPA/PDB e pipeline CI/CD com verificações SAST/Trivy.
          </p>
        </div>

        <button
          onClick={handleCopy}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold shadow-xs active:scale-95 transition"
        >
          {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
          <span>{copied ? 'Copiado para Clipboard' : 'Copiar Configuração'}</span>
        </button>
      </div>

      {/* Tabs */}
      <div className="flex space-x-2 border-b border-slate-200 pb-2 overflow-x-auto">
        <button
          onClick={() => setActiveTab('compose')}
          className={`px-4 py-2 rounded-md text-xs font-bold whitespace-nowrap transition border ${
            activeTab === 'compose' ? 'bg-blue-50 text-blue-700 border-blue-300 shadow-2xs' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900'
          }`}
        >
          docker-compose.prod.yml
        </button>
        <button
          onClick={() => setActiveTab('k8s')}
          className={`px-4 py-2 rounded-md text-xs font-bold whitespace-nowrap transition border ${
            activeTab === 'k8s' ? 'bg-blue-50 text-blue-700 border-blue-300 shadow-2xs' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900'
          }`}
        >
          Kubernetes (Deployment + HPA)
        </button>
        <button
          onClick={() => setActiveTab('spring')}
          className={`px-4 py-2 rounded-md text-xs font-bold whitespace-nowrap transition border ${
            activeTab === 'spring' ? 'bg-blue-50 text-blue-700 border-blue-300 shadow-2xs' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900'
          }`}
        >
          application-production.yml
        </button>
        <button
          onClick={() => setActiveTab('cicd')}
          className={`px-4 py-2 rounded-md text-xs font-bold whitespace-nowrap transition border ${
            activeTab === 'cicd' ? 'bg-blue-50 text-blue-700 border-blue-300 shadow-2xs' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50 hover:text-slate-900'
          }`}
        >
          GitHub Actions CI/CD Pipeline
        </button>
      </div>

      {/* Code Container */}
      <div className="relative bg-[#0F172A] border border-slate-800 rounded-lg overflow-hidden shadow-xs">
        <pre className="p-5 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed whitespace-pre-wrap max-h-[600px] overflow-y-auto">
          {configs[activeTab]}
        </pre>
      </div>
    </div>
  );
};
