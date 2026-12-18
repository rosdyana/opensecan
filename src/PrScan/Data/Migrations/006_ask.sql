-- F41: comments in finding threads that PrScan handled ("/ask ..."). One row per handled comment; comment ids are only
-- unique inside a thread, so the key is the thread plus the comment. kind: answer, noai, limit, skipped or error.
-- Only "answer" rows count against the limits. The token columns are the AI usage of the answer, independent of any scan.
CREATE TABLE ask_replies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_id TEXT NOT NULL,
  pr_id INTEGER NOT NULL,
  thread_id INTEGER NOT NULL,
  comment_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  asked_by TEXT NOT NULL DEFAULT '',
  provider TEXT NULL,
  model TEXT NULL,
  answered_at TEXT NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  UNIQUE (repo_id, pr_id, thread_id, comment_id)
);
CREATE INDEX ix_ask_repo_time ON ask_replies (repo_id, answered_at);
CREATE INDEX ix_ask_thread ON ask_replies (repo_id, pr_id, thread_id, kind);
