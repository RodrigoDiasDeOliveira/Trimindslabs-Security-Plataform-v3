-- Secure bootstrap state and authoritative tenant registry.
CREATE TABLE IF NOT EXISTS tenants (
 id UUID PRIMARY KEY,
 tenant_key VARCHAR(100) NOT NULL UNIQUE,
 display_name VARCHAR(200) NOT NULL,
 status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
 created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS bootstrap_state (
 id SMALLINT PRIMARY KEY,
 consumed_at TIMESTAMP WITH TIME ZONE NULL,
 tenant_id UUID NULL,
 admin_identity_id UUID NULL,
 CONSTRAINT ck_bootstrap_state_singleton CHECK (id = 1),
 CONSTRAINT fk_bootstrap_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
 CONSTRAINT fk_bootstrap_admin FOREIGN KEY (admin_identity_id) REFERENCES identities(id)
);
INSERT INTO bootstrap_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
