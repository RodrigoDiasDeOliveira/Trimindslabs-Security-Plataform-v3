export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type AuditCategory = 'AUTHENTICATION' | 'AUTHORIZATION' | 'DATA_ISOLATION' | 'CRYPTOGRAPHY' | 'RESILIENCE' | 'OBSERVABILITY' | 'DEVOPS_CONFIG';
export type ModuleName = 
  | 'security-gateway'
  | 'security-auth'
  | 'security-identity'
  | 'security-access-control'
  | 'security-policy-engine'
  | 'security-risk-engine'
  | 'security-audit'
  | 'security-intelligence'
  | 'shared'
  | 'infra'
  | 'admin-console';

export type ActiveTab = 
  | 'summary'
  | 'findings'
  | 'topology'
  | 'gateway-sandbox'
  | 'opa-playground'
  | 'risk-engine'
  | 'audit-chain'
  | 'identity-rbac'
  | 'auth-studio'
  | 'devops';

export interface AuditFinding {
  id: string;
  title: string;
  module: ModuleName;
  filePath: string;
  severity: SeverityLevel;
  category: AuditCategory;
  cwe: string;
  cvss: number;
  description: string;
  impact: string;
  vulnerableCode: string;
  remediatedCode: string;
  remediationExplanation: string;
  isResolved: boolean;
  adrReference?: string;
}

export interface ServiceNode {
  id: string;
  name: string;
  module: ModuleName;
  port: number;
  status: 'HEALTHY' | 'WARNING' | 'CRITICAL' | 'STANDBY';
  description: string;
  latencyMs: number;
  memoryMb: number;
  requestsPerSec: number;
  dependencies: string[];
  techStack: string[];
}

export interface Tenant {
  id: string;
  name: string;
  tier: 'ENTERPRISE' | 'PROFESSIONAL' | 'STARTER';
  status: 'ACTIVE' | 'SUSPENDED';
  allowedRegions: string[];
  createdAt: string;
}

export interface IdentityUser {
  id: string;
  tenantId: string;
  email: string;
  fullName: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'LOCKED' | 'PROVISIONED';
  mfaEnabled: boolean;
  mfaType: 'TOTP' | 'WEBAUTHN' | 'SMS' | 'NONE';
  roles: string[];
  lastLoginIp: string;
  lastLoginGeo: { city: string; country: string; lat: number; lng: number };
  lastLoginAt: string;
  failedLoginAttempts: number;
}

export interface RoleDefinition {
  name: string;
  description: string;
  permissions: string[];
  isSystem: boolean;
}

export interface OpaPolicy {
  id: string;
  name: string;
  version: string;
  description: string;
  targetService: string;
  regoCode: string;
  isActive: boolean;
  lastUpdated: string;
}

export interface RiskSignal {
  type: string;
  score: number;
  weight: number;
  detail: string;
  triggered: boolean;
}

export interface RiskEvaluationResult {
  overallScore: number;
  riskTier: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  recommendedAction: 'ALLOW' | 'REQUIRE_MFA' | 'STEP_UP_PASSKEY' | 'BLOCK_AND_ALERT';
  signals: RiskSignal[];
  evaluatedAt: string;
}

export interface AuditLogEntry {
  id: string;
  sequence: number;
  tenantId: string;
  actor: string;
  action: string;
  targetResource: string;
  status: 'SUCCESS' | 'DENIED' | 'FAILED' | 'CHALLENGED';
  occurredAt: string;
  payloadJson: string;
  prevHash: string;
  entryHash: string;
  ipAddress: string;
  isValidChain?: boolean;
}

export interface GatewayRequestLog {
  id: string;
  timestamp: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  path: string;
  tenantId: string;
  identityId: string;
  roles: string[];
  riskScore: number;
  rateLimitRemaining: number;
  statusCode: number;
  latencyMs: number;
  decision: 'ALLOWED' | 'BLOCKED_BY_POLICY' | 'RATE_LIMITED' | 'UNAUTHORIZED' | 'MFA_REQUIRED';
}
