-- V3__add_identity_profile_and_reset.sql: Adds full_name, password_reset_token, and password_reset_expires_at
ALTER TABLE identities ADD COLUMN IF NOT EXISTS full_name VARCHAR(255);
ALTER TABLE identities ADD COLUMN IF NOT EXISTS password_reset_token VARCHAR(255);
ALTER TABLE identities ADD COLUMN IF NOT EXISTS password_reset_expires_at TIMESTAMP WITH TIME ZONE;

CREATE INDEX IF NOT EXISTS idx_identities_reset_token ON identities (password_reset_token);
