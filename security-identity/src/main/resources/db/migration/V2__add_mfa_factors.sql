-- V2__add_mfa_factors.sql: Multi-Factor Authentication factors table (TOTP, WebAuthn/FIDO2)
CREATE TABLE IF NOT EXISTS mfa_factors (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    identity_id UUID NOT NULL,
    factor_type VARCHAR(30) NOT NULL, -- TOTP, WEBAUTHN, BACKUP_CODES
    secret_encrypted VARCHAR(512) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE', -- PENDING_ENROLLMENT, ACTIVE, REVOKED
    last_used_at TIMESTAMP WITH TIME ZONE NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_mfa_identity FOREIGN KEY (identity_id) REFERENCES identities (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mfa_factors_identity ON mfa_factors (identity_id);
