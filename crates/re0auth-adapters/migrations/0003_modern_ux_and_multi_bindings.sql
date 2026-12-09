-- no-transaction
PRAGMA foreign_keys = OFF;

BEGIN IMMEDIATE;

CREATE TABLE bindings_new (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    upstream_id TEXT NOT NULL,
    upstream_user_id TEXT NOT NULL,
    upstream_display_name TEXT NOT NULL DEFAULT '',
    account_label TEXT NOT NULL DEFAULT '',
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'needs_reauth', 'revoked')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_refreshed_at INTEGER,
    last_error_code TEXT,
    revoked_at INTEGER
);

INSERT INTO bindings_new (
    id, user_id, upstream_id, upstream_user_id,
    upstream_display_name, account_label, is_default,
    status, created_at, updated_at, last_refreshed_at, last_error_code, revoked_at
)
SELECT
    id, user_id, upstream_id, upstream_user_id,
    '', '', CASE WHEN status != 'revoked' THEN 1 ELSE 0 END,
    status, created_at, updated_at, last_refreshed_at, last_error_code, revoked_at
FROM bindings;

DROP TABLE bindings;
ALTER TABLE bindings_new RENAME TO bindings;

CREATE INDEX IF NOT EXISTS idx_bindings_user ON bindings (user_id);
CREATE INDEX IF NOT EXISTS idx_bindings_revoked ON bindings (revoked_at) WHERE status = 'revoked';
CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_default
    ON bindings (user_id, upstream_id) WHERE is_default = 1 AND status != 'revoked';
CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_user_upstream_account
    ON bindings (user_id, upstream_id, upstream_user_id) WHERE status != 'revoked';

CREATE TABLE IF NOT EXISTS pending_upstream_revocations (
    id TEXT PRIMARY KEY,
    binding_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    dek_nonce BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_upstream_revocations_due
    ON pending_upstream_revocations (next_retry_at);

CREATE TABLE IF NOT EXISTS pending_identities (
    ticket_hash BLOB PRIMARY KEY,
    provider TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    display_name TEXT NOT NULL,
    return_to TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_pending_identities_expires
    ON pending_identities (expires_at);

ALTER TABLE identities ADD COLUMN provider TEXT NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN display_label TEXT NOT NULL DEFAULT '';

ALTER TABLE sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN ip_prefix TEXT NOT NULL DEFAULT '';

ALTER TABLE clients ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN homepage_url TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN logo_url TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_audit_actor_occurred
    ON audit_logs (actor_user_id, occurred_at DESC);

COMMIT;

PRAGMA foreign_keys = ON;
PRAGMA foreign_key_check;
