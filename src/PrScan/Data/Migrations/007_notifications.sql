-- F42 notifications. Per repo: who is told and for which events. The Teams webhook URL is a secret (it carries a signature): it is
-- stored encrypted with Data Protection and never read back into a page.
CREATE TABLE repo_notify (
  repo_id TEXT PRIMARY KEY,
  emails TEXT NOT NULL DEFAULT '',
  teams_url_protected TEXT,
  on_gate_failed INTEGER NOT NULL DEFAULT 1,
  on_scan_error INTEGER NOT NULL DEFAULT 1,
  on_passed_after_failing INTEGER NOT NULL DEFAULT 0
);

-- One row per scan and channel: the primary key is the dedupe (a scan notifies a channel once, also after a restart or re-publish).
CREATE TABLE notify_sent (
  scan_id INTEGER NOT NULL,
  channel TEXT NOT NULL,
  event TEXT NOT NULL,
  at TEXT NOT NULL,
  ok INTEGER,
  message TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, channel)
);

-- The latest outcome per repo and channel, shown on Admin, Health. The message never holds a secret.
CREATE TABLE notify_status (
  repo_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  at TEXT NOT NULL,
  ok INTEGER NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (repo_id, channel)
);
