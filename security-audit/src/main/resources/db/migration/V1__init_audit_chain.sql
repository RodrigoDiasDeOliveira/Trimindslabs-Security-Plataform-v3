-- V1__init_audit_chain.sql: Cryptographic SHA-256 Audit Log and Tenant Sequence Lock
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Pessimistic locking table to eliminate race conditions during hash chain appending (SEC-007)
CREATE TABLE IF NOT EXISTS tenant_audit_sequences (
    tenant_id UUID PRIMARY KEY,
    current_sequence BIGINT NOT NULL DEFAULT 0,
    last_entry_hash VARCHAR(64) NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Immutable audit log table
CREATE TABLE IF NOT EXISTS audit_entries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    sequence_number BIGINT NOT NULL,
    actor_id UUID NOT NULL,
    action VARCHAR(100) NOT NULL,
    resource VARCHAR(255) NOT NULL,
    status VARCHAR(30) NOT NULL,
    payload_json TEXT NOT NULL,
    client_ip VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    previous_hash VARCHAR(64) NOT NULL,
    current_hash VARCHAR(64) NOT NULL,
    CONSTRAINT uk_tenant_sequence UNIQUE (tenant_id, sequence_number)
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_seq ON audit_entries (tenant_id, sequence_number);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_entries (timestamp);
