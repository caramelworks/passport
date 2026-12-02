-- Migration: create_oauth_refresh_tokens_table
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    access_token_id INTEGER NOT NULL,
    token           TEXT NOT NULL UNIQUE,
    revoked         INTEGER NOT NULL DEFAULT 0,
    expires_at      DATETIME,
    FOREIGN KEY (access_token_id) REFERENCES oauth_access_tokens(id) ON DELETE CASCADE
);
