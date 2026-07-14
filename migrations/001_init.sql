-- Enables the pgcrypto extension for gen_random_uuid() if UUID generation
-- is needed outside the application layer.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- secrets stores encrypted credentials.
-- The encrypted_val column contains AES-256-GCM ciphertext.
-- The encrypted_dek column contains the Vault-encrypted data encryption key.
-- Neither column ever contains plaintext.
CREATE TABLE IF NOT EXISTS secrets (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT        NOT NULL,
    owner_id        TEXT        NOT NULL DEFAULT '',
    cred_type       TEXT        NOT NULL,
    encrypted_val   BYTEA       NOT NULL,
    encrypted_dek   BYTEA       NOT NULL,
    inject_config   JSONB       NOT NULL DEFAULT '{}',
    allowed_targets TEXT[]      NOT NULL DEFAULT '{}',
    default_target  TEXT        NOT NULL DEFAULT '',
    revoked         BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_secrets_owner_id ON secrets (owner_id);

-- agent_keys stores bcrypt hashes of agent API keys.
-- Plaintext keys are never stored; only the bcrypt hash is persisted.
CREATE TABLE IF NOT EXISTS agent_keys (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash    TEXT        NOT NULL,
    agent_id    TEXT        NOT NULL,
    owner_id    TEXT        NOT NULL DEFAULT '',
    revoked     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index on key_hash is intentionally omitted: bcrypt hashes are salted and
-- cannot be looked up by value. Authentication requires a full scan + compare.
CREATE INDEX IF NOT EXISTS idx_agent_keys_agent_id ON agent_keys (agent_id);

-- agent_grants records which agents may use which secrets.
-- Revocation sets revoked = TRUE; records are never deleted to preserve audit trail.
CREATE TABLE IF NOT EXISTS agent_grants (
    agent_id    TEXT        NOT NULL,
    secret_id   UUID        NOT NULL REFERENCES secrets (id),
    revoked     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (agent_id, secret_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_grants_lookup
    ON agent_grants (agent_id, secret_id) WHERE revoked = FALSE;

-- audit_log is append-only. Rows are never updated or deleted.
CREATE TABLE IF NOT EXISTS audit_log (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id    TEXT        NOT NULL,
    secret_id   UUID        NOT NULL,
    target_url  TEXT        NOT NULL,
    method      TEXT        NOT NULL,
    status      INT         NOT NULL,
    latency_ms  BIGINT      NOT NULL,
    ip          TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent_id   ON audit_log (agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_secret_id  ON audit_log (secret_id);
