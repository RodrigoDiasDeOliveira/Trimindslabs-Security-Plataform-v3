-- Move identity ownership to Organization while keeping Tenant as an optional isolation context.
-- Existing tenant-scoped identities are backfilled from their tenant's organization.

ALTER TABLE identities
    ADD COLUMN IF NOT EXISTS organization_id UUID;

UPDATE identities i
SET organization_id = t.organization_id
FROM tenants t
WHERE i.organization_id IS NULL
  AND i.tenant_id = t.id;

-- Every existing identity must now have an operational organization.
ALTER TABLE identities
    ALTER COLUMN organization_id SET NOT NULL;

-- Tenant is no longer the mandatory ownership boundary.
ALTER TABLE identities
    ALTER COLUMN tenant_id DROP NOT NULL;

ALTER TABLE identities
    ADD CONSTRAINT fk_identity_organization
    FOREIGN KEY (organization_id) REFERENCES organizations(id);

ALTER TABLE identities
    ADD CONSTRAINT ck_identity_tenant_belongs_to_organization
    CHECK (
        tenant_id IS NULL
        OR EXISTS (
            SELECT 1
            FROM tenants t
            WHERE t.id = tenant_id
              AND t.organization_id = organization_id
        )
    );

CREATE INDEX IF NOT EXISTS idx_identities_organization_id
    ON identities(organization_id);

CREATE INDEX IF NOT EXISTS idx_identities_organization_username
    ON identities(organization_id, username);

CREATE INDEX IF NOT EXISTS idx_identities_tenant_username
    ON identities(tenant_id, username);
