-- Migration: create_oauth_auth_codes_table
CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code         TEXT PRIMARY KEY,
    client_id    INTEGER NOT NULL,
    user_id      TEXT NOT NULL,
    redirect_uri TEXT NOT NULL DEFAULT '',
    scopes       TEXT NOT NULL DEFAULT '[]',
    revoked      INTEGER NOT NULL DEFAULT 0,
    expires_at   DATETIME NOT NULL,
    FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE
);
