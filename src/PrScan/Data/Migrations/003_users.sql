-- People who signed in, and their PrScan role (Viewer, Reviewer or Admin). Roles live here, not in Entra.
CREATE TABLE users (
  oid TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  created TEXT,
  last_signin TEXT,
  disabled INTEGER NOT NULL DEFAULT 0
);
