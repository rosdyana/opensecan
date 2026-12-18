-- Personal access tokens for the MCP endpoint. Only the SHA-256 of the token is stored, never the token.
CREATE TABLE access_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hash TEXT NOT NULL UNIQUE,
  owner_oid TEXT NOT NULL,
  owner_name TEXT NOT NULL,
  name TEXT NOT NULL,
  roles TEXT NOT NULL,
  created TEXT NOT NULL,
  expires TEXT NOT NULL,
  last_used TEXT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ix_access_tokens_owner ON access_tokens (owner_oid, id);
