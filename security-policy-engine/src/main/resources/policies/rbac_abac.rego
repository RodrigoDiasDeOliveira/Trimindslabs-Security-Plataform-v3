package triminds.authz

import future.keywords.in

default allow = false
default authorized = false

# Rule 1: SUPER_ADMIN has full permissions across all tenant resources
allow {
    some role in input.subject.roles
    role == "ROLE_SUPER_ADMIN"
}

# Rule 2: SECURITY_ADMIN has full read/write for security policies, audit, and IAM
allow {
    some role in input.subject.roles
    role == "ROLE_SECURITY_ADMIN"
    input.resource.type in ["policy", "audit", "identity", "mfa", "access_rule"]
}

# Rule 3: TENANT_ADMIN has access within their own tenant domain
allow {
    some role in input.subject.roles
    role == "ROLE_TENANT_ADMIN"
    input.subject.tenant_id == input.resource.tenant_id
    input.resource.type != "global_system_config"
}

# Rule 4: AUDITOR has read-only access to audit logs and compliance reports
allow {
    some role in input.subject.roles
    role == "ROLE_AUDITOR"
    input.action == "READ"
    input.resource.type in ["audit_log", "compliance_report", "risk_metrics"]
    input.subject.tenant_id == input.resource.tenant_id
}

# Rule 5: STANDARD_USER has scoped read/write to self-owned resources
allow {
    some role in input.subject.roles
    role == "ROLE_STANDARD_USER"
    input.subject.tenant_id == input.resource.tenant_id
    input.resource.owner_id == input.subject.user_id
    input.action in ["READ", "UPDATE"]
}

# Environmental Attribute: Enforce maximum risk score threshold (CARTA integration)
deny_high_risk {
    input.context.risk_score > 75
}

# Final Decision: allow must be true and high risk must not be triggered
authorized {
    allow
    not deny_high_risk
}
