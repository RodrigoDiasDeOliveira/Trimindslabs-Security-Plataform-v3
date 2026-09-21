-- Move identity ownership to Organization while keeping Tenant optional.

ALTER TABLE identities ADD COLUMN IF NOT EXISTS organization_id UUID;

UPDATE identities i
SET organization_id = t.organization_id
FROM tenants t
WHERE i.organization_id IS NULL
  AND i.tenant_id = t.id;

ALTER TABLE identities ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE identities ALTER COLUMN tenant_id DROP NOT NULL;

ALTER TABLE identities
    ADD CONSTRAINT fk_identity_organization
    FOREIGN KEY (organization_id) REFERENCES organizations(id);

ALTER TABLE tenants
    ADD CONSTRAINT uq_tenant_id_organization UNIQUE (id, organization_id);

ALTER TABLE identities
    ADD CONSTRAINT fk_identity_tenant_organization
    FOREIGN KEY (tenant_id, organization_id)
    REFERENCES tenants(id, organization_id);

CREATE INDEX IF NOT EXISTS idx_identities_organization_id ON identities(organization_id);
CREATE INDEX IF NOT EXISTS idx_identities_organization_username ON identities(organization_id, username);
CREATE INDEX IF NOT EXISTS idx_identities_tenant_username ON identities(tenant_id, username);
