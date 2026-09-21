-- Organization is the operational/ownership boundary.
-- Tenant remains an optional isolation context above this layer.

CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY,
    organization_key VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(200) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

ALTER TABLE tenants ADD COLUMN IF NOT EXISTS organization_id UUID;

-- Existing installations were tenant-rooted. Backfill one organization per tenant
-- without depending on a database UUID extension.
INSERT INTO organizations (id, organization_key, display_name)
SELECT md5('triminds-legacy-organization:' || t.tenant_key)::uuid,
       'legacy-' || LEFT(md5(t.tenant_key), 16),
       t.display_name
FROM tenants t
WHERE t.organization_id IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM organizations o
      WHERE o.organization_key = 'legacy-' || LEFT(md5(t.tenant_key), 16)
  );

UPDATE tenants t
SET organization_id = o.id
FROM organizations o
WHERE t.organization_id IS NULL
  AND o.organization_key = 'legacy-' || LEFT(md5(t.tenant_key), 16);

ALTER TABLE tenants
    ALTER COLUMN organization_id SET NOT NULL;

ALTER TABLE tenants
    ADD CONSTRAINT fk_tenant_organization
    FOREIGN KEY (organization_id) REFERENCES organizations(id);

CREATE INDEX IF NOT EXISTS idx_tenants_organization_id
    ON tenants(organization_id);
