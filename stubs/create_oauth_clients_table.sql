-- Migration: create_oauth_clients_table
CREATE TABLE IF NOT EXISTS oauth_clients (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT,
    name            TEXT NOT NULL,
    secret          TEXT NOT NULL,  -- SHA-256 hex of the plain-text secret
    redirect_uri    TEXT NOT NULL DEFAULT '',
    is_confidential INTEGER NOT NULL DEFAULT 1,
    revoked         INTEGER NOT NULL DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);
