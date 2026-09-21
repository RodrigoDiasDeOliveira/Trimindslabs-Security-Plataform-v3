-- V1__init_identity.sql: Core identity and multi-tenant user table
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS identities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uk_identities_tenant_username UNIQUE (tenant_id, username),
    CONSTRAINT uk_identities_tenant_email UNIQUE (tenant_id, email)
);

CREATE INDEX IF NOT EXISTS idx_identities_tenant ON identities (tenant_id);
CREATE INDEX IF NOT EXISTS idx_identities_email ON identities (email);

CREATE TABLE IF NOT EXISTS identity_roles (
    identity_id UUID NOT NULL,
    role_name VARCHAR(50) NOT NULL,
    assigned_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (identity_id, role_name),
    CONSTRAINT fk_identity_roles_identity FOREIGN KEY (identity_id) REFERENCES identities (id) ON DELETE CASCADE
);
