import { Tenant, IdentityUser, RoleDefinition, OpaPolicy, AuditLogEntry } from '../types/security';

export const INITIAL_TENANTS: Tenant[] = [
  {
    id: 'ten-enterprise-alpha',
    name: 'Alpha Bank & Trust Corp',
    tier: 'ENTERPRISE',
    status: 'ACTIVE',
    allowedRegions: ['US-EAST', 'EU-CENTRAL', 'BR-SOUTH'],
    createdAt: '2026-01-15T08:00:00Z'
  },
  {
    id: 'ten-fintech-brazil',
    name: 'PagFacil Fintech SA',
    tier: 'ENTERPRISE',
    status: 'ACTIVE',
    allowedRegions: ['BR-SOUTH', 'SA-EAST'],
    createdAt: '2026-02-10T14:30:00Z'
  },
  {
    id: 'ten-med-health',
    name: 'BioHealth Integrated Systems',
    tier: 'PROFESSIONAL',
    status: 'ACTIVE',
    allowedRegions: ['US-WEST', 'EU-WEST'],
    createdAt: '2026-03-01T10:15:00Z'
  }
];

export const INITIAL_IDENTITIES: IdentityUser[] = [
  {
    id: 'usr-sec-rodrigo',
    tenantId: 'ten-enterprise-alpha',
    email: 'rodrigo.oliveira@triminds.io',
    fullName: 'Rodrigo Dias de Oliveira',
    status: 'ACTIVE',
    mfaEnabled: true,
    mfaType: 'WEBAUTHN',
    roles: ['ROLE_SUPER_ADMIN', 'ROLE_SECURITY_ENGINEER'],
    lastLoginIp: '189.40.82.114',
    lastLoginGeo: { city: 'São Paulo', country: 'Brazil', lat: -23.5505, lng: -46.6333 },
    lastLoginAt: '2026-08-31T03:45:00Z',
    failedLoginAttempts: 0
  },
  {
    id: 'usr-aud-helena',
    tenantId: 'ten-enterprise-alpha',
    email: 'helena.vance@triminds.io',
    fullName: 'Helena Vance (Compliance)',
    status: 'ACTIVE',
    mfaEnabled: true,
    mfaType: 'TOTP',
    roles: ['ROLE_AUDITOR', 'ROLE_COMPLIANCE_OFFICER'],
    lastLoginIp: '54.233.10.45',
    lastLoginGeo: { city: 'São Paulo', country: 'Brazil', lat: -23.5505, lng: -46.6333 },
    lastLoginAt: '2026-08-31T01:20:00Z',
    failedLoginAttempts: 0
  },
  {
    id: 'usr-dev-marcus',
    tenantId: 'ten-fintech-brazil',
    email: 'marcus.chen@pagfacil.com.br',
    fullName: 'Marcus Chen (Lead Dev)',
    status: 'ACTIVE',
    mfaEnabled: true,
    mfaType: 'TOTP',
    roles: ['ROLE_DEVELOPER'],
    lastLoginIp: '177.18.204.91',
    lastLoginGeo: { city: 'Rio de Janeiro', country: 'Brazil', lat: -22.9068, lng: -43.1729 },
    lastLoginAt: '2026-08-30T18:10:00Z',
    failedLoginAttempts: 1
  },
  {
    id: 'usr-ops-suspicious',
    tenantId: 'ten-fintech-brazil',
    email: 'external.contractor@partner.net',
    fullName: 'Contractor Service Account',
    status: 'ACTIVE',
    mfaEnabled: false,
    mfaType: 'NONE',
    roles: ['ROLE_USER'],
    lastLoginIp: '185.220.101.5',
    lastLoginGeo: { city: 'Frankfurt (Tor Exit)', country: 'Germany', lat: 50.1109, lng: 8.6821 },
    lastLoginAt: '2026-08-31T03:50:00Z',
    failedLoginAttempts: 4
  }
];

export const INITIAL_ROLES: RoleDefinition[] = [
  {
    name: 'ROLE_SUPER_ADMIN',
    description: 'Full root administrative privileges across all tenant resources and security engines',
    permissions: [
      'identity:*',
      'policy:*',
      'access:*',
      'audit:*',
      'risk:*',
      'gateway:manage',
      'secrets:manage'
    ],
    isSystem: true
  },
  {
    name: 'ROLE_SECURITY_ENGINEER',
    description: 'Can manage policies, tune risk rules, investigate threats and inspect gateway telemetry',
    permissions: [
      'identity:read',
      'policy:read',
      'policy:write',
      'policy:evaluate',
      'risk:read',
      'risk:configure',
      'audit:read',
      'intel:read'
    ],
    isSystem: true
  },
  {
    name: 'ROLE_AUDITOR',
    description: 'Read-only access to immutable audit trails, compliance reports, and cryptographic proofs',
    permissions: [
      'audit:read',
      'audit:verify',
      'audit:export',
      'policy:read',
      'identity:read'
    ],
    isSystem: true
  },
  {
    name: 'ROLE_DEVELOPER',
    description: 'Standard API consumer with access to core business resources and SDK token generation',
    permissions: [
      'api:read',
      'api:write',
      'identity:self',
      'token:mint'
    ],
    isSystem: false
  },
  {
    name: 'ROLE_USER',
    description: 'Minimal consumer privileges with strict rate-limiting and least privilege enforcement',
    permissions: [
      'api:read',
      'identity:self'
    ],
    isSystem: false
  }
];

export const INITIAL_OPA_POLICIES: OpaPolicy[] = [
  {
    id: 'pol-production-mfa-01',
    name: 'Enforce Step-Up MFA for Production Mutations',
    version: 'v1.4',
    description: 'Requires multi-factor authentication or low risk score (< 40) for DELETE and POST mutations on production resources',
    targetService: 'security-gateway',
    isActive: true,
    lastUpdated: '2026-08-30T12:00:00Z',
    regoCode: `package triminds.authz

default allow = false

# Allow read requests unconditionally for authorized tenants
allow {
    input.method == "GET"
    input.authenticated == true
}

# Require MFA or Low Risk for destructive mutations
allow {
    input.method in ["POST", "PUT", "DELETE"]
    input.authenticated == true
    input.mfa_verified == true
    input.risk_score < 60
}

# Allow Super Admins with hardware WebAuthn
allow {
    "ROLE_SUPER_ADMIN" in input.roles
    input.mfa_type == "WEBAUTHN"
}

# Decision Metadata Reason
reason = "Request allowed by production Zero Trust mutation policy" {
    allow
}
else = "Step-up MFA required or high risk anomaly detected" {
    not allow
}`
  },
  {
    id: 'pol-geo-restriction-02',
    name: 'Strict Sovereign Geo-Fencing & Tor Exit Blocking',
    version: 'v2.1',
    description: 'Blocks requests originating from unauthorized jurisdictions or known anonymization proxies',
    targetService: 'security-gateway',
    isActive: true,
    lastUpdated: '2026-08-28T09:15:00Z',
    regoCode: `package triminds.geofence

default allow = false

# Block known Tor exits and blacklisted ASNs
is_blocked_ip {
    input.is_tor_exit == true
}

# Evaluate allowed region membership
allow {
    not is_blocked_ip
    input.origin_region in input.allowed_tenant_regions
}

reason = "Access granted within compliant geo-boundary" {
    allow
}
else = "Access rejected: Geo-boundary violation or anonymizer detected" {
    not allow
}`
  },
  {
    id: 'pol-privileged-escalation-03',
    name: 'Privileged Role Assignment Dual-Custody Approval',
    version: 'v1.0',
    description: 'Enforces dual-custody verification before granting ROLE_SUPER_ADMIN or critical security permissions',
    targetService: 'security-access-control',
    isActive: true,
    lastUpdated: '2026-08-29T16:45:00Z',
    regoCode: `package triminds.rbac

default allow = false

# Standard role assignments allowed for Org Admins
allow {
    "ROLE_SUPER_ADMIN" in input.caller_roles
    not ("ROLE_SUPER_ADMIN" in input.target_roles)
}

# Super Admin grant requires two-person approval signature
allow {
    "ROLE_SUPER_ADMIN" in input.target_roles
    input.secondary_approver_signed == true
    input.approval_ticket_valid == true
}

reason = "Dual custody verified for privileged role assignment" {
    allow
}
else = "Dual custody secondary approval required for SUPER_ADMIN role grant" {
    not allow
}`
  }
];

export const INITIAL_AUDIT_LOGS: AuditLogEntry[] = [
  {
    id: 'aud-001',
    sequence: 1,
    tenantId: 'ten-enterprise-alpha',
    actor: 'SYSTEM_BOOTSTRAP',
    action: 'SYSTEM_INITIALIZATION',
    targetResource: 'cluster:triminds-prod',
    status: 'SUCCESS',
    occurredAt: '2026-08-31T01:00:00Z',
    payloadJson: JSON.stringify({ event: 'Cluster bootstrap', version: '2.4.0', jwksKeyId: 'triminds-rsa-1' }),
    prevHash: 'GENESIS_BLOCK_TRIMINDS_000000000000000000000000000000000000000000000000',
    entryHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    ipAddress: '127.0.0.1',
    isValidChain: true
  },
  {
    id: 'aud-002',
    sequence: 2,
    tenantId: 'ten-enterprise-alpha',
    actor: 'rodrigo.oliveira@triminds.io',
    action: 'POLICY_DEPLOYED',
    targetResource: 'policy:pol-production-mfa-01',
    status: 'SUCCESS',
    occurredAt: '2026-08-31T02:15:20Z',
    payloadJson: JSON.stringify({ policyId: 'pol-production-mfa-01', version: 'v1.4', digest: 'sha256:7f83b1' }),
    prevHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    entryHash: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
    ipAddress: '189.40.82.114',
    isValidChain: true
  },
  {
    id: 'aud-003',
    sequence: 3,
    tenantId: 'ten-enterprise-alpha',
    actor: 'rodrigo.oliveira@triminds.io',
    action: 'AUTHENTICATION_SUCCESS',
    targetResource: 'auth:jwt-issue',
    status: 'SUCCESS',
    occurredAt: '2026-08-31T03:45:10Z',
    payloadJson: JSON.stringify({ authMethod: 'WEBAUTHN', mfa: true, claimsCount: 8, ttlSeconds: 900 }),
    prevHash: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
    entryHash: 'c70144f6f8bbbf7b4a2bfcb1ad9b6574f8cf1c0d0c3a8123282b0e6981881729',
    ipAddress: '189.40.82.114',
    isValidChain: true
  },
  {
    id: 'aud-004',
    sequence: 4,
    tenantId: 'ten-enterprise-alpha',
    actor: 'external.contractor@partner.net',
    action: 'ACCESS_EVALUATION',
    targetResource: 'api/identity/credentials',
    status: 'DENIED',
    occurredAt: '2026-08-31T03:51:00Z',
    payloadJson: JSON.stringify({ reason: 'High Risk Score (85) & Tor Exit detected', policy: 'pol-geo-restriction-02' }),
    prevHash: 'c70144f6f8bbbf7b4a2bfcb1ad9b6574f8cf1c0d0c3a8123282b0e6981881729',
    entryHash: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    ipAddress: '185.220.101.5',
    isValidChain: true
  }
];
