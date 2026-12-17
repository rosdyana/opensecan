CREATE TABLE repos (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  provider TEXT NULL,
  gate TEXT NOT NULL DEFAULT 'high',
  scan_drafts INTEGER NOT NULL DEFAULT 0,
  last_gc_at TEXT NULL,
  builtin_only INTEGER NOT NULL DEFAULT 0,
  disabled_scanners TEXT NOT NULL DEFAULT '',
  quality_gate INTEGER NOT NULL DEFAULT 0,
  trial INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_id TEXT NOT NULL,
  pr_id INTEGER NOT NULL,
  source_commit TEXT NOT NULL,
  target_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  attempt INTEGER NOT NULL DEFAULT 1,
  trigger_kind TEXT NOT NULL,
  provider TEXT NULL,
  model TEXT NULL,
  queued_at TEXT NOT NULL,
  started_at TEXT NULL,
  finished_at TEXT NULL,
  summary TEXT NULL,
  error TEXT NULL,
  gate_result TEXT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  tool_calls INTEGER NOT NULL DEFAULT 0,
  published INTEGER NOT NULL DEFAULT 0,
  iteration_id INTEGER NULL,
  requested_by TEXT NULL,
  merge_base TEXT NULL,
  config_hash TEXT NULL,
  review_kind TEXT NULL,
  review_note TEXT NULL,
  checks TEXT NULL,
  warnings TEXT NULL,
  trial INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ix_scans_pr ON scans (repo_id, pr_id, id);
CREATE INDEX ix_scans_status ON scans (status, id);
CREATE INDEX ix_scans_queued_at ON scans (queued_at);
CREATE INDEX ix_scans_repo_status ON scans (repo_id, status, queued_at);
CREATE INDEX ix_scans_commit ON scans (repo_id, pr_id, source_commit, target_ref);
CREATE INDEX ix_repos_enabled ON repos (enabled);

-- One row per finding for the life of a PR; scans link to it through scan_findings.
CREATE TABLE findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_id TEXT NOT NULL,
  pr_id INTEGER NOT NULL,
  fingerprint TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  line_text TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  suggestion TEXT NULL,
  anchored INTEGER NOT NULL,
  state TEXT NOT NULL,
  first_scan_id INTEGER NOT NULL,
  last_scan_id INTEGER NOT NULL,
  thread_id INTEGER NULL,
  comment_id INTEGER NULL,
  thread_status TEXT NULL,
  waived INTEGER NOT NULL DEFAULT 0,
  waived_by TEXT NULL,
  reactivated INTEGER NOT NULL DEFAULT 0,
  rendered_hash TEXT NULL,
  last_seen_commit TEXT NOT NULL DEFAULT '',
  fixed_commit TEXT NULL,
  reopen_commit TEXT NULL,
  reason TEXT NULL,
  reopen_kind TEXT NULL,
  last_reply_key TEXT NULL,
  source TEXT NOT NULL DEFAULT 'ai',
  rule_id TEXT NOT NULL DEFAULT '',
  existing INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ix_findings_pr ON findings (repo_id, pr_id);
CREATE INDEX ix_findings_fp ON findings (repo_id, pr_id, fingerprint);

CREATE TABLE scan_findings (
  scan_id INTEGER NOT NULL,
  finding_id INTEGER NOT NULL,
  state TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id)
);

-- Every file of the PR diff in a scan, with the blob ids that tell the next scan whether its own diff changed.
CREATE TABLE scan_files (
  scan_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  base_blob TEXT NOT NULL,
  source_blob TEXT NOT NULL,
  outcome TEXT NOT NULL,
  PRIMARY KEY (scan_id, path)
);

-- The PR summary as entries per file, so an incremental scan keeps those of files it did not review again.
CREATE TABLE summary_items (
  scan_id INTEGER NOT NULL,
  ord INTEGER NOT NULL,
  kind TEXT NOT NULL,
  file TEXT NOT NULL,
  text TEXT NOT NULL,
  PRIMARY KEY (scan_id, ord)
);

CREATE TABLE skipped_files (
  scan_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  reason TEXT NOT NULL
);
CREATE INDEX ix_skipped_scan ON skipped_files (scan_id);

-- Summary comment of a PR; kept outside scans so it survives re-scans.
CREATE TABLE pr_state (
  repo_id TEXT NOT NULL,
  pr_id INTEGER NOT NULL,
  summary_thread_id INTEGER NULL,
  summary_comment_id INTEGER NULL,
  last_status TEXT NULL,
  last_status_commit TEXT NULL,
  PRIMARY KEY (repo_id, pr_id)
);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
