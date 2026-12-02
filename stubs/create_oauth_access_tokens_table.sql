-- Migration: create_oauth_access_tokens_table
CREATE TABLE IF NOT EXISTS oauth_access_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id  INTEGER NOT NULL,
    user_id    TEXT,
    name       TEXT,
    token      TEXT NOT NULL UNIQUE,  -- SHA-256 hex
    scopes     TEXT NOT NULL DEFAULT '[]',  -- JSON array
    revoked    INTEGER NOT NULL DEFAULT 0,
    expires_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_oat_token ON oauth_access_tokens(token);
