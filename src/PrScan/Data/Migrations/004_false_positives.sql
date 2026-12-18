-- F39: findings a Reviewer or Admin marked as false positives, remembered per repository by a match key.
-- Key: built-in "b|<rule id>|<file>|<normalized line text>", AI "a|<category>|<file>|<normalized line text>".
CREATE TABLE false_positives (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_id TEXT NOT NULL,
  match_key TEXT NOT NULL,
  rule_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  file TEXT NOT NULL DEFAULT '',
  line_text TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  source_finding_id INTEGER
);
CREATE UNIQUE INDEX ix_false_positives_key ON false_positives (repo_id, match_key);
