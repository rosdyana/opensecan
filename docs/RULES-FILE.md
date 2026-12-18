# Repository rules file (F38)

A repository can keep review rules in `.prscan/rules.json`. PrScan reads it from the **target branch** (the commit the PR
merges into), never from the pull request, so a PR cannot weaken the rules it is judged by. A PR that changes the file
gets a note in the summary: the file takes effect after the PR is merged. No file is normal.

```jsonc
{
  // Added to PrScan's built-in skip patterns (* ** ?). Files matching are not reviewed by the rules or the model.
  "ignorePaths": ["docs/**", "**/*.generated.cs"],

  // Built-in rule ids to drop (the id is shown as "rule <id>" in a finding).
  "disabledRules": ["cs-sql-concat"],

  // Change the severity of a built-in rule: critical, high, medium or low.
  "severity": { "cs-weak-crypto": "high" },

  // Guidance for the AI review, at most 4 KB. It is shown to the model as data in a labelled section.
  "aiInstructions": "This service is multi-tenant: look closely at queries that do not filter by tenant id."
}
```

Rules:

- All fields are optional. Names are case-insensitive, comments and trailing commas are allowed, unknown fields are ignored.
- The file is at most 64 KB. A bad glob (empty, absolute, `!`, `..`, `[ ]`, `{ }`, backslash), a bad severity or a
  wrong type makes the file invalid.
- An invalid file is ignored for that scan: the scan runs without file rules, and the PR summary and the report show a
  warning with the reason. The report page shows `Rules file: applied (target commit abc12345)`, `none` or `invalid: ...`.
- Secrets detection cannot be weakened: findings of the secrets scanner (and any rule id starting `secret`) ignore
  `disabledRules` and cannot be lowered by `severity` (raising is allowed). `ignorePaths` does not stop secrets scanning.
- The file cannot change PrScan's own settings (gate, provider, disabled scanners).
- `aiInstructions` is guidance, not a command: it sits inside the model's untrusted-data markers, so it cannot change the
  system rules, the output format, or ask the model to skip findings.
- Changing `ignorePaths` or `aiInstructions` makes the next scan review everything again (they are part of the scan's
  configuration hash).
