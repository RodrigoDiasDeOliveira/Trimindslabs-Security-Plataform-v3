-- V1__init_access_control.sql: Multi-tenant Access Rules and Role Assignments
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS access_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    rule_name VARCHAR(100) NOT NULL,
    resource_pattern VARCHAR(255) NOT NULL,
    action VARCHAR(50) NOT NULL,
    effect VARCHAR(20) NOT NULL DEFAULT 'ALLOW',
    required_role VARCHAR(50) NOT NULL,
    conditions_json TEXT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uk_access_rules_tenant_name UNIQUE (tenant_id, rule_name)
);

CREATE INDEX IF NOT EXISTS idx_access_rules_tenant ON access_rules (tenant_id);

CREATE TABLE IF NOT EXISTS user_role_bindings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_name VARCHAR(50) NOT NULL,
    granted_by VARCHAR(100) NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uk_user_role_bindings UNIQUE (tenant_id, user_id, role_name)
);

CREATE INDEX IF NOT EXISTS idx_role_bindings_tenant_user ON user_role_bindings (tenant_id, user_id);
