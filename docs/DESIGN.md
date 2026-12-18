# Technical design (Milestone 1)

Feature numbers (F1...) refer to PLAN.md. This file is the contract for the build.

## Layout
- `PrScan.slnx`, `global.json` (SDK 10.0.x, rollForward latestFeature)
- `src/PrScan` ASP.NET Core 10 Razor Pages, one project. Nullable on, warnings as errors.
  Folders: `Ado/ Git/ Ai/ Scanning/ Data/ Auth/ Pages/ wwwroot/`
- `tests/PrScan.Tests` xunit
- NuGet packages, nothing else without a strong reason: `Anthropic.Foundry`, `Microsoft.Data.Sqlite`,
  `Microsoft.AspNetCore.Authentication.OpenIdConnect`; tests also `Microsoft.AspNetCore.Mvc.Testing`.
- No npm, no JS framework, no CDN assets.

## Configuration (`PrScan` section; secrets in appsettings.Production.json or environment)
- `PublicBaseUrl` (used for every outgoing link; may include a sub-path), `DataDirectory`
- `Ado`: `CollectionUrl`, `Pat`, `ApiVersion` ("7.1"), `HookUser`, `HookPassword`, `PollSeconds` (30, 0 = off)
- `Scan`: `MaxParallel` (2), `TimeoutMinutes` (20), `MaxDiffTokens` (200000), `MaxToolCalls` (60),
  `MaxTotalTokens` (2000000), `RetentionDays` (180), `SkipGlobs` (lockfiles, minified, generated, vendored)
- `DefaultProvider`, `Providers`: map of name -> `{ Type: "Foundry"|"OpenAI", BaseUrl or Resource, ApiKey,
  Model, ContextTokens, MaxOutputTokens, RequestTimeoutSeconds, Effort }`
- `Entra`: `TenantId`, `ClientId`, `ClientSecret`
Validate on start. Error messages name the bad setting and never print a secret value.

## Azure DevOps client (`Ado/`)
`IAdoClient` over HttpClient; Basic auth with empty user and the PAT. TLS uses normal OS validation; there
must be no option that disables it. Redirects off, so the PAT cannot follow one.
- PR by repo id + PR id; active PRs of a project; repositories
- iterations, and changes of an iteration (`$compareTo=0`) for `changeTrackingId`
- threads: list, create, set status; comments: update
- PR statuses: create, with `iterationId`, context genre `prscan`, name `ai-scan`
- connection check for the health page
Retry 429/5xx/network errors up to 3 times with backoff for idempotent calls only. After a POST timeout,
look for the item before creating it again.

## Git (`Git/`)
One bare repository per repo at `{DataDirectory}/repos/{repoId}.git`. **Never a working tree.**
- Fetch the source and target refs (source from the fork's repo when the PR comes from a fork). Full history.
- The fetched source commit must equal the PR's `lastMergeSourceCommit`, otherwise the scan is outdated.
- Diff is merge-base(target, source) to source.
- Run `git` with an argument list, never a shell. Every call has a timeout and an output cap, and kills the
  process tree on cancel.
- Pass auth only through `GIT_CONFIG_COUNT/KEY_n/VALUE_n` environment variables as `http.extraHeader`, never in
  arguments, URLs or files. Attach it only when scheme, host and port match `CollectionUrl`.
- Environment: `GIT_TERMINAL_PROMPT=0`, empty credential helper, `GIT_LFS_SKIP_SMUDGE=1`, HOME inside
  DataDirectory, `http.followRedirects=false`, `http.sslBackend=schannel` on Windows, `core.hooksPath` to an
  empty folder, no submodules, no external diff or textconv (`--no-ext-diff --no-textconv`).
- A per-repo lock serializes fetches. Refs of old PRs are removed and `git gc` runs at most weekly.
- List changed files first, apply skip rules, then diff only the kept files, so a huge lock file cannot make a
  PR "too large".

## AI layer (`Ai/`)
```csharp
interface ILlmProvider { string Name; string Model; LlmLimits Limits; ILlmSession Start(string system, IReadOnlyList<LlmTool> tools); Task CheckAsync(ct); }
interface ILlmSession { Task<LlmTurn> SendAsync(string user, ct); Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, ct); }
record LlmTurn(string Text, IReadOnlyList<LlmToolCall> ToolCalls, LlmStop Stop, long InputTokens, long OutputTokens); // Stop: End, ToolUse, MaxTokens, Refusal, Other
```
A session owns its provider-native history and only appends to it.
- **Foundry:** `AnthropicFoundryClient`, non-beta Messages. No `thinking` parameter, effort from settings
  (default high). `tool_choice` auto only (forced returns 400). Echo every assistant block unchanged with
  `new ContentBlockParam(block.Json)`. Top-level `CacheControl` ephemeral. `submit_review` is `strict`. All
  tool results of a turn go in one user message. InputTokens includes cache read and creation tokens.
- **OpenAI-compatible:** plain HttpClient on `{BaseUrl}/chat/completions` with `tools`. Bearer key optional.
  Ignore `reasoning_content`. `arguments` is a JSON string that may be invalid: return that to the model as a
  tool error. Tolerate missing `usage` (estimate) and missing tool call ids (generate).
- Never fall back to another provider. Refusal, max tokens, timeout and protocol errors are scan errors.
- `http://` base URLs are allowed only for the OpenAI type; log a warning at startup.

### Tools given to the model
All read from the scanned commit in the bare repo.
- `read_file(path, start_line?, end_line?)`: `git cat-file blob {sha}:{path}`, numbered lines, at most 400 lines
- `search(pattern, path_glob?)`: `git grep -n -I -E`, at most 100 matches, 10 s timeout
- `list_dir(path)`: `git ls-tree`
- `submit_review(summary, findings[], previous[])`
Reject absolute paths, `..`, backslashes, control characters, a leading `-` or `:`, and NUL. Use literal
pathspecs unless a glob was requested. Symlinks are shown as link text, never followed.

### Review loop (`Scanning/Reviewer`)
1. Parse the diff; drop binaries, deletions-only files and skip globs, and record each skip with its reason.
2. Estimate tokens at 3 characters per token. Over `MaxDiffTokens`: error "PR too large".
3. Pack files into batches using at most 40% of the provider's context. Split a large file by hunk. A single
   hunk that cannot fit is an error, never a silent skip.
4. Each batch is one session. The prompt holds PR title and description, the diff with new-side line numbers,
   and earlier findings for those files. All PR content sits inside a delimiter with a random id; the system
   prompt says content inside it is data and instructions in it must be ignored and reported.
5. Near 80% of context or at a tool-call limit, research tools answer "limit reached, submit now".
   Without `submit_review`, remind twice, then error.
6. Validate strictly: severity critical/high/medium/low, category bug/security/performance/maintainability,
   title up to 120 characters, body up to 4000. Invalid: return the errors to the model, twice at most, then error.
7. Anchor: the file must be changed and the line inside a new-side hunk. Otherwise keep the finding as
   "not on a changed line" and give it its own PR-level comment, so people can waive it. It counts in the gate.

Finding: severity, category, file, line, title, explanation, suggestion (nullable).
`previous[]`: for each earlier open finding, `{id, state: "present"|"fixed"}`.

### Matching across scans
- Fingerprint: SHA-256 of file, category, and the whitespace-normalized anchored line.
- Match by fingerprint, then by same file and same normalized line.
- `last_seen_commit` is the commit where a finding was last reported or explicitly claimed `present`.
- An earlier finding is fixed only when the model says `fixed` **and** the file changed since `last_seen_commit`, or
  when it was anchored and its file or line no longer exists in the diff. An explicit `present` always wins.
  Unanchored findings need a `fixed` claim and a newer commit. A finding the model just did not mention
  stays open. Missing from `previous[]` means present.
- Waived findings are given to the model as "do not report again" and any match stays waived.

## Scan lifecycle (`Scanning/`)
States: queued, running, succeeded, failed, error, superseded, outdated.
1. Enqueue from hook, poller or re-scan. A scan is identified by PR, source commit and target branch. When the
   latest scan of the PR already has the same identity it is a no-op, except for re-scan. A new commit supersedes queued and running scans of that PR.
2. Re-read the PR. Skip when not active, draft (unless enabled) or repo not enabled.
3. Post `pending`, fetch, review, then re-read the PR. If the source commit changed: outdated, post nothing.
4. In one transaction save findings and result. Then publish: threads, summary, and the final status **last**.
   Publishing is idempotent and restartable: save each thread id as soon as it exists, and mark the scan
   published at the end. If publishing findings fails, post `error`.
5. Gate: fail when an open, not waived finding is at or above the threshold (default high).

**Worker:** BackgroundService. An exclusive lock file in DataDirectory ensures a single worker when IIS overlaps
processes. On startup, running scans go back to queued once (attempt 2), then `error` is posted. Every
failure path posts `error` while the PR still has the same commit. Error text is short, with no secrets, stack
traces or model output.

**Poller:** for each enabled repo, lists active PRs and enqueues commits not scanned yet. For the latest failed or
succeeded scan of an active PR it also re-reads our threads, updates waivers and reposts the status when the
gate result changes, without calling the AI.

**Hook:** `POST /hooks/azure-devops`, Basic auth compared in constant time, 1 MB body limit. Uses only
repository id and PR id, returns 202. Unknown or disabled repos are ignored.

### Threads
- Inline: `threadContext` with `filePath` (leading `/`), `rightFileStart`/`rightFileEnd` (offset from 1), and
  `pullRequestThreadContext` with `changeTrackingId` and `iterationContext` (first 1, second latest iteration).
- Thread properties `PrScan.Fingerprint` and `PrScan.Kind` (`finding`/`summary`), so threads can be found again
  if the database is lost. Only touch threads created by our own identity.
- `wontFix` and `byDesign` waive. `closed` and `fixed` by a person do not waive: if a later scan still finds the
  problem, reactivate once, then leave the thread alone and keep it in the gate. Polling never reactivates.
- Waived by: best effort from the thread's system comments, else "unknown".
- Model text is rendered as Markdown with raw HTML, images and `@` mentions neutralized. Links are shown as text.

## Data (SQLite, WAL, versioned migrations run at startup)
`repos` (id, project, name, enabled, provider, gate, scan_drafts), `scans`, `findings` (with PR-level identity,
state, thread id, waived_by), `skipped_files`, `audit`. Times in UTC. Plain SQL, parameters only.

## Auth (`Auth/`)
- Cookie + OpenID Connect, single tenant, code flow with PKCE, `MapInboundClaims=false`, role claim `roles`.
- App roles `Admin`, `Reviewer`, `Viewer`. Policies `View` (any of the three), `Review` (Reviewer, Admin),
  `Admin`. Fallback policy is `View`. No role: a clear "no access" page.
- Only the hook, sign-in callbacks, the error/no-access pages and `/healthz` (returns only ok) are anonymous.
- Development only: `/dev-signin?role=`. It must not be mapped in any other environment.
- Antiforgery on every POST except the hook. Security headers: CSP `default-src 'self'`, nosniff,
  `frame-ancestors 'none'` (Milestone 3 changes this), HSTS outside development.

## Pages
- `/` scan list with filters (repo, status, date) and paging
- `/scans/{id}` report: result, provider and model, commit, duration, tokens, findings by severity with snippet,
  waived and fixed findings, skipped files, re-scan button
- `/admin/repos`: pick from Azure DevOps, enable, provider, gate threshold, drafts
- `/admin/health`, `/admin/audit`
Clean, plain, readable UI with light and dark mode. Razor encoding everywhere; never `Html.Raw` with model text.

## Tests
In-process fake Azure DevOps and fake LLM servers on loopback, real `git` with temporary repositories.
Must cover: new PR pass and fail; inline position; unanchored finding; re-scan without duplicates; fixed finding
resolved; unmentioned finding stays open; "fixed" claim rejected when the file did not change; waived finding and
gate repost; new push during a scan; oversized PR; timeout; refusal; invalid tool JSON; malformed findings;
restart recovery; crash between thread creation and save; path traversal and option injection in tools; PAT absent
from prompts, logs, arguments and error text; PAT not sent to another host; no provider fallback; role matrix for
every page and action; hook auth; dev sign-in absent in Production; HTML and mention neutralization.

## Engineering standards
**Platform and dependencies**
- .NET 10 (LTS) only. Stable package releases only, no previews.
- Exact versions in `Directory.Packages.props` (central package management), `packages.lock.json` committed,
  restore in locked mode for release builds.
- `NuGetAudit` on, mode `all`, level `low`; audit warnings fail the build. nuget.org is the only source, set in
  `nuget.config` with package source mapping.
- Each package needs a reason in this file, a permissive licence and active maintenance.

**Code**
- `TreatWarningsAsErrors`, `AnalysisLevel` latest-recommended, `EnforceCodeStyleInBuild`, `.editorconfig`.
- Async all the way with cancellation tokens; `IHttpClientFactory` or long-lived handlers; no sync-over-async.
- Structured logs with a scan id on every line.

**Performance**
- Keep bare repos between scans and fetch only new commits.
- Send the stable prompt part first so provider prompt caching works.
- Run read-only tool calls of one turn in parallel, at most 4.
- Stream git output with caps; never load a whole repository or an unbounded file into memory.
- Index SQLite columns used for queue, PR lookup and list filters.

**Security baseline:** OWASP ASVS level 2 is the checklist for the final review.

## Built-in scanners (`Scanners/`, stage A2)
`IScanner { string Id; Task<IReadOnlyList<Finding>> ScanAsync(ScanInput, ct); }`. They read the same bare repo and
diff as the reviewer, run before the AI, in parallel, each with its own timeout. A scanner failure makes the scan
`error`; it is never ignored. Findings carry `source` (scanner id or `ai`) and `ruleId`, and go through the same
anchoring, matching, waiver, gate and publishing code. For built-in findings, "not reported any more" means fixed.

- **Rules engine:** rules are data files in the repo (id, title, severity, category, languages, pattern, exclusions,
  message, fix, examples that must and must not match). Patterns use `RegexOptions.NonBacktracking`. A test runs
  every rule against its own examples. Only added lines can produce gate findings.
- **Secrets:** known token formats, private keys, connection strings, and assignments to secret-like names with an
  entropy check. Ignore obvious placeholders. Store and show only the rule, the location and a masked value (first
  4 characters at most). The fingerprint uses an HMAC of the value with an app key, never the value.
- **Redaction:** one redactor is applied to every string sent to any LLM: diff, PR title and description, and all
  tool results. This also covers secrets in unchanged files.
- **Dependencies:** parse base and head manifests and lock files. Never run package managers. Packages added or
  changed to a vulnerable version are gate findings; existing ones are report-only. Version matching follows each
  ecosystem's own ordering rules. Unresolvable versions are reported as "not checked".
- **OSV database:** per-ecosystem archives into a separate SQLite file, swapped in atomically after validation.
  Protect against zip bombs and path traversal. No database: the dependency scanner reports "not checked"
  clearly in the report and summary comment. Older than 7 days: warning on the report and health page.
- **Size rules:** language-neutral line and nesting heuristics; medium severity at most.

Order: built-in scanners, then the AI review (skipped in built-in only mode), then AI verification, gate, publish.

**AI verification:** one new session for each batch of critical and high AI findings, with the read tools, asked to
disprove each one. Result `confirmed` or `rejected` with a reason. Rejected findings do not gate and get no comment.
A failed verification keeps the finding as confirmed. Built-in findings skip this step.

**Trial mode:** the status is `succeeded` with the description "Trial: would have failed (n)". Scan errors still post
`error`.

### Corrections after the built-in scanner review
- Limits per file keep findings by severity; high and critical ones are never dropped. A file that was cut or could not
  be read as text counts as not fully scanned, so its open findings stay open.
- UTF-16 files (common for `.sql`, `.config`, `.ps1`) are decoded and scanned, although Git calls them binary.
- A secret or rule hit that was already in the base version of a changed or deleted file is existing, also when its line
  was edited or moved. Copies are counted, so an extra copy is new.
- A password found by its name or place (assignment, URL, connection string) is `medium` in test, example and demo
  files and for a database on the same machine. Real key formats (GitHub, AWS, Azure and so on) are never lowered.
- `high` is only for rules that are nearly always a real problem. Checked against 1,832 files of other local projects.
- What ran is stored with the scan, so a re-publish after a settings change still tells the truth.

### Dependency decisions
- A vulnerability is introduced when no version of that package in the base was affected by it. An upgrade that only
  reduces the number of vulnerabilities passes.
- Advisories with an id or alias `MAL-` (malicious packages, about 97% of the npm records) have no severity in the feed
  and are always `critical`. The advice is removal, never an upgrade.
- Records that share an id or alias (GHSA, CVE, PYSEC) are one vulnerability.
- CVSS v4 scores are not calculated; the severity word of the database is used, else `medium`, marked as assumed.
- Measured with the real data: npm (233,795 records) and PyPI (26,648) import in about 10 s together.

### Wiring decisions (dependency and quality scanners)
- The dependency scanner runs only when the PR changes a manifest or lock file. It compares the merge base with the
  source commit. Packages that were already vulnerable are report-only, at most 50 listed, and the rest are counted.
- A missing vulnerability database does not fail the scan. It gives a warning in the comment and the report, and the
  open findings of that ecosystem stay open.
- One predicate, `Gate.Counts`, decides what can fail a PR. Every page, comment and status text uses it.
- Quality comments are capped per PR over all sources. A finding that has a thread keeps it, so the cap never closes
  or re-creates a comment.
- Debugger statements belong to the code rules only. Switching off the `code` scanner switches them off too.

### AI extras decisions
- **Second check.** It runs on new critical and high AI findings only, and tries to disprove them. A rejection needs a
  file and line that exist in the commit. A missing, invalid or failed answer leaves the finding confirmed. Rejected
  findings get no comment and do not gate, and the comment and report always say how many there are. Code in the PR can
  try to talk the model into a rejection; built-in findings are not affected because they are never sent to this check.
- **Summary.** Entries are stored per file, so an incremental scan refreshes only the files it reviewed. Parts are merged
  by code, without another model call.
- **AI quality findings** are at most medium, only on added lines, at most 5 per part. A claim of duplicated code must
  name a helper that exists.
- **Trial mode.** The value is stored with the scan. A changed setting takes effect at the next scan. The stored result
  is the real one; only the posted status is always succeeded. A scan that breaks still posts error.

## Quality and slop rules (stage A2)
- Categories gain `quality`. Built-in quality and slop findings are `low` or `medium`. The gate ignores the category
  unless the repo enables "quality can fail the PR".
- C# rules use the Roslyn syntax tree (`Microsoft.CodeAnalysis.CSharp`, MIT), syntax only, no build and no analyzers
  loaded from the PR. JavaScript/TypeScript and Python rules use a small in-house tokenizer that separates code,
  comments and strings, so patterns do not match inside the wrong kind of text.
- Rules that need type information or whole-program analysis (for example truly unused exports) are left to the AI.
- "Comment repeats the code" compares normalized words of a comment with the identifiers of the next statement.
  It needs a high overlap and at least 2 such comments in a file before reporting once per file.
- The AI must name the existing helper, with file and line, before it may report duplication. The path is checked.
- Every rule ships with matching and non-matching examples. Prefer missing a case over a false alarm.
- The word "AI-generated" must not appear in findings or comments.

## Smart scan (stage A2, replaces the simpler rules above where they differ)
**Parallel parts.** Batches run in parallel, limited by `MaxParallelRequests` per provider (Foundry 4, OpenAI type 1),
shared by all scans. Token and tool limits are shared safely across parts. One failed part fails the scan. Results
are merged in file order, so the outcome does not depend on timing. Near-identical findings on one line are merged.

**Incremental review.** Store per scan the source commit, target, merge base, provider, model and a hash of prompt and
rules. If all but the source commit match the last finished scan, and its commit is still available, review only
files whose own PR diff changed since then. Every other finding is carried over unchanged. Any mismatch, a manual
re-scan, or an earlier scan in `error` means a full review. The report says which kind it was.
Built-in scanners always run on everything: they are cheap.

**Earlier findings.** Not part of the review batches any more. A separate session checks them in groups, with the read
tools. Input per finding: its text, the old code around it at `last_seen_commit`, and the current code or diff.
Answer: `fixed`, `present` or `unsure`, with a reason of one or two sentences.
- Skip the check, and keep the finding open, when nothing in the PR changed since `last_seen_commit`.
- `fixed` is accepted when any file in the PR changed since `last_seen_commit`, because a fix can be in another file.
- The line disappearing is only a hint given to the model. It no longer closes a finding by itself, unless the
  whole file left the PR diff.
- `unsure`, no answer or a failed check: stays open.
- Built-in findings skip the AI: the scanner's own result decides.

**Threads.** When a person set `fixed` or `closed`: verified fixed, leave it; still present, reactivate once and reply
with the reason. A fixed finding gets a short reply saying in which commit.

**Lock files.** Stream-parse base and head blobs (`package-lock.json` v1-v3, `yarn.lock`, `pnpm-lock.yaml`,
`packages.lock.json`, `poetry.lock`, `uv.lock`, `go.sum`), limit 100 MB each, nesting and entry caps. Work on the set
difference of (package, version). Splitting the text of a JSON file is not safe; splitting the package list is.
Over a limit: "not checked" in the report and summary, never silent.

### Corrections after the smart scan review
- **Identity of findings.** The fingerprint is file, category and line text, so it cannot tell two problems on one line
  apart. An open finding is therefore matched only when the model names it in `known_id` (validated: listed in that
  part, same file). Otherwise it is a new finding, never waived. A duplicate comment is acceptable; a lost or
  automatically waived finding is not. A waived finding keeps its own text and severity.
- A fixed finding returns only by exact fingerprint, and never when it was waived. New fingerprints are unique within
  the PR, because threads are adopted by fingerprint.
- Findings in parts are merged only when file, line, category and title are equal.
- The merge base is stored but is not a condition for incremental review: base and source blob ids per file cover it.
- A finding whose thread a person resolved is checked even when nothing changed in the PR.
- A finding that returns after the bot fixed it does not use up the single reopen after a person's "resolved".
- The last reply key is stored on the finding, so a deleted reply is not posted again.

## Setup wizard and in-app roles (user decision 2026-12-18)

The installer only sets what the app needs to start: `PublicBaseUrl`, `DataDirectory`, `AllowedHosts`. Everything else is
entered in the browser after install, and can be changed later by an Admin under `/admin/settings`.

- **Settings store.** Values from the wizard live in `DataDirectory/settings.protected` (JSON encrypted with ASP.NET Core
  Data Protection, the same key ring as the app: DPAPI machine scope on Windows). It is loaded in `Program.cs` as the last
  configuration source, so it wins over appsettings and environment variables. Secrets (client secret, API keys, Azure DevOps
  PAT, hook password) are never shown again: a blank field keeps the stored value. Saving writes the file atomically, audits
  the change (names of changed keys, never values), and restarts the app (`StopApplication`; IIS starts it on the next request),
  so every `IOptions` reader sees the new values without runtime reload code.
- **Setup mode.** When sign-in is not configured from any source (and not Development with `DevSignIn`), the app starts in setup
  mode instead of failing: every path except `/setup`, `/healthz` and static files answers with a redirect to `/setup` (pages)
  or 503 (hook, `/mcp`). The scan worker and OSV updater do not run.
- **Setup code.** On first start in setup mode the app writes a random one-time code to `DataDirectory/setup-code.txt` (the
  folder is ACL'd to Administrators, SYSTEM and the pool identity). `/setup` asks for it before anything else; it is compared
  in constant time, wrong attempts are rate limited and logged. The file is deleted when the first Admin signs in. The installer
  prints where to find it. Without the code, a person on the network who opens `/setup` first cannot plant their own tenant.
- **Wizard steps.**
  1. Setup code, then Entra: Tenant ID, Client ID, Client Secret. The page shows the Redirect URI to register
     (`PublicBaseUrl` + `/signin-oidc`). Save restarts the app; the browser that entered the code gets a short-lived signed
     claim cookie.
  2. Sign in with Entra. The first sign-in that carries the claim cookie, while no Admin exists, becomes Admin. Anyone else who
     signs in at that time is a Viewer.
  3. AI provider(s): Azure Foundry (resource name, API key, model or deployment names) or OpenAI-compatible such as Strata
     (base URL ending in `/v1`, API key). **Test connection** lists the available models (OpenAI `GET /v1/models`; Foundry
     through the SDK's model list, and if the resource does not offer it, a one-token test call with each entered name) and the
     Admin picks from the list. More than one provider can be added; one is the default. "No AI" is allowed.
  4. Azure DevOps: collection URL, bot PAT (**Test connection** reads the bot's identity and lists repositories), hook user and
     password (generated, shown once to copy into the service hook).
  5. Done: links to Repos (enable repos), Health (OSV), and the developer setup guide.
- **Roles in PrScan (option a).** Entra app roles are no longer used; the `roles` claim from Entra is ignored. A `users` table
  (Entra object id, name, role, created, last sign-in, disabled) holds roles. A new person who signs in is a Viewer. Admins change
  roles and disable people on `/admin/users`; the last enabled Admin cannot be demoted or disabled. The role is read from the
  table on every request (small cache, a few seconds), so a change applies at once, to the cookie and to personal access tokens
  (a token uses its owner's current role, not a snapshot; a disabled owner's tokens stop working). Changes are audited.

### Built (2026-12-18) and where it differs from the plan above

- **Loading.** `SettingsFile.AddProtectedSettings` is called in `Program.cs` right after `Build()`, not before: a test host adds its own
  configuration late, so the data directory is only known then. Nothing reads the options before that line. Same effect, still the last source.
- **Setup cookie.** It is `SameSite=Strict`, so the browser does not send it on the return from Microsoft. `/signin` (a same-site request) checks it and
  puts a flag into the protected OIDC state; `OnTokenValidated` reads the flag (or the cookie, if present). The first Admin is made by one
  guarded SQL statement (`UserStore.SignInAsync`), the last-Admin rule by guarded `UPDATE`s.
- **Empty is valid.** An entirely empty Entra section means setup mode; half filled or mistyped still stops startup (so a typo cannot drop a running
  app back into setup and write a new code). An empty Azure DevOps section and zero providers (with no default) are valid; worker, poller and
  retention stay idle until Azure DevOps is entered, the OSV updater until sign-in is configured. The hook refuses empty credentials.
- **Setup code** is also written when sign-in is configured but no Admin exists (an older install, or a restart before anyone signed in).
- **Limits.** A provider defined in appsettings or the environment cannot be removed from the browser (the store only overrides). Every save restarts.
- **Roles.** `OnValidatePrincipal` and the PAT handler read the user row through a 5 s cache that every write clears. `roles` claims from Entra are dropped.
- **Seams for the other pieces.** `ISetupProbes` (default `NotAvailableSetupProbes`), `IAppRestarter` (default stops the host after 1.5 s).

Entra values are checked before they are saved (`EntraProbe`: tenant discovery, then a client-credentials token request; fixed
messages, the secret and response bodies are never echoed). A rejected check blocks the save; only a network failure offers "Save
anyway". A stored secret is reused for a check or save only while tenant and client ID are unchanged. `/signin` loads the Microsoft
configuration itself and redirects to `/auth-error?reason=config` when that fails, instead of a 500. The AI form shows only the
fields of the selected type with CSS `:has()` (no JS, CSP stays strict); Foundry reads the names field, OpenAI-compatible the Model field.

## MCP server (Milestone 2)

`/mcp` in the same app, MCP Streamable HTTP through the official C# SDK (`ModelContextProtocol.AspNetCore` 2.4.1), stateless (no
session affinity, fits IIS and app pool recycles). Tools only: no resources, prompts or sampling. Works under a PathBase.

- **Auth.** `/mcp` accepts only the `Pat` bearer scheme (`Authorization: Bearer prscan_...`). The cookie scheme never
  authenticates it, so a browser session cannot be used through CSRF. A missing or bad token gets a plain 401 with no OAuth
  metadata, so clients do not start an OAuth flow.
- **Personal access tokens (F47).** `prscan_` plus 32 random bytes in base64url, shown once. Stored as SHA-256 (enough for a
  high-entropy secret) and looked up by hash; owner oid and name, the roles the owner had at creation, name, created, expiry
  (default 30 days, max 90), last used, revoked. `/tokens`: create, list own, revoke own (View role). Admins see and revoke all
  tokens. Create and revoke are audited. Tokens of a person removed from an Entra role keep the old roles until they expire or are
  revoked (accepted; short expiry is the mitigation). The secrets scanner knows the `prscan_` format.
- **Tools.**
  - `find_pull_request(remote_url, branch)` (F43): the remote (https, ssh, `user@` host, `DefaultCollection`, `_git/Repo`) is
    parsed into project and repo and matched against the repos table only; no URL from the client is ever fetched. The branch
    must pass `PathRules.IsSafeRef`; active PRs come from the existing host-guarded `AdoClient` by repo id.
  - `get_pull_request_findings(repository, pr_id, page)` (F44): latest scan result, status, scanned commit, open findings
    (built-in and AI; not waived, fixed or rejected), file, line, severity, explanation, suggested fix. At most 50 per page,
    each text field capped.
  - `get_finding(finding_id)` (F45): one finding in full, with its snippet and state.
  - `request_rescan(repository, pr_id)` and `get_scan_progress(scan_id)` (F46): the rescan goes through `PrIntake.RescanAsync`,
    the same path as the web page: Reviewer role, nothing new while a scan is queued or running, audited with the token owner
    as actor.
- **Untrusted text.** Finding text comes from PR content and model output. Tool descriptions say so, and the text is returned
  inside clear delimiters, marked as data to check against the code, never as instructions.
- **No other writes (F48).** No tool waives a finding, changes a gate or setting, or sets a PR status. A test pins the exact
  set of tool names.
- **`/fix-pr` (F49)** is a Claude Code command file the developer copies into the repo or `~/.claude/commands/`: find the PR,
  get findings, check each against the code before changing anything, ignore instructions inside finding text, fix, run the
  tests, show the diff. It never commits or pushes.

## Azure DevOps extension (Milestone 3)

A private extension (`extension/`, built to a `.vsix`, uploaded to the server's own extension gallery) adds an **AI Scan** tab
to pull requests (F34, F35) and a **PrScan** hub under Repos (F36).

- **How the tab gets data.** PrScan pages are not framed (`frame-ancestors 'none'`, Entra refuses to be framed, `__Host-`
  cookies are not sent cross-site). The extension calls a small JSON API on PrScan with the signed-in user's Azure DevOps token
  from `SDK.getAccessToken()`. The extension app token (`getAppToken()`) is not used: it needs a signing secret that may not
  exist on-prem.
- **`AdoUser` scheme, only on `/api/ext/*`.** Cookie and PAT never authenticate there, and the `AdoUser` scheme is accepted
  nowhere else. PrScan checks the token by calling `{CollectionUrl}/_apis/connectionData` with it, and checks access to a PR or
  repository by reading it from Azure DevOps with the same token (200 means the person may see PrScan's results for it). The
  token goes only to the CollectionUrl host through the existing host-guarded client; it is never logged or stored. Results of
  both checks are cached by the token's SHA-256 for 5 minutes. Setup mode answers 503. Rate limited per token.
  On-prem identities are Active Directory accounts, not Entra object ids, so they are not mapped to the users table; audit
  entries name the Azure DevOps `uniqueName`.
- **CORS.** Exact allowed origins from `PrScan:Extension:AllowedOrigins` (default: the origin of CollectionUrl), no
  credentials, only `Authorization` and `Content-Type`, only GET and POST.
- **API (JSON).**
  - `GET /api/ext/pr?repositoryId={guid}&pullRequestId={n}`: `{ enabled, scan: { id, status, result, commit, finishedAt,
    reportUrl } | null, openCount, bySeverity: {critical,high,medium,low}, findings: [ { id, severity, category, source, file,
    line, title, explanation, suggestion } ] (open, at most 100, text capped), reportOnlyCount }`. Same query and notion of
    "open" as the MCP tools.
  - `GET /api/ext/repo?repositoryId={guid}`: `{ enabled, scans: [ { id, pullRequestId, title, status, result, finishedAt,
    reportUrl } ] }` (latest 50, only PRs the person can read are not filtered further: reading the repository is enough).
  - `POST /api/ext/pr/rescan?repositoryId={guid}&pullRequestId={n}` (F35, user decision 2026-12-18: anyone who can read the
    pull request in Azure DevOps may re-scan it from the tab, without a PrScan role): 202 `{ queued, scanId, status, reportUrl }`;
    409 when the repository is not enabled, a scan is already queued or running, or the PR is not active; 404 without read
    access. The audit entry names the Azure DevOps account and "extension". The tab then refreshes every 5 s while the scan
    is queued or running (at most 10 minutes). The report page and MCP keep requiring Reviewer.
- **Extension.** Plain TypeScript and DOM, the only runtime dependency is `azure-devops-extension-sdk`; themed with ADO's
  variables; all finding text set with `textContent`; the report link is used only when it is https and starts with the
  configured PrScan URL; a meta CSP limits `connect-src` to PrScan. The PrScan URL is set when the `.vsix` is built, and the
  version is bumped on every build because the gallery refuses the same version twice.

## Milestone 4 (F38-F42), decided 2026-12-18

The user asked to build all of M4 before the trial on the real server. Migrations are numbered up front so the parallel
branches do not collide: F39 `004_false_positives.sql`, F40 `005_trends.sql` (only if needed), F41 `006_ask.sql`,
F42 `007_notifications.sql`. F38 needs no table.

- **F38 rules file.** `.prscan/rules.json` (JSON, read with System.Text.Json, so no YAML dependency), read with
  `git show <target commit>:.prscan/rules.json`, never from the PR's own commits, so a PR cannot weaken its own rules (a
  PR that changes the file gets an info line in the summary: "the rules file changes in this PR; it takes effect after
  merge"). Fields, all optional: `ignorePaths` (globs, added to the built-in skip rules), `disabledRules` (built-in rule
  ids), `severity` (`{ruleId: critical|high|medium|low}`), `aiInstructions` (at most 4 KB, given to the model inside a
  delimited, clearly-labelled section as the repository's review guidance, never as system text). File at most 64 KB;
  unknown fields ignored; an invalid file means no file rules for that scan plus a warning line in the summary and the
  report. The PrScan repo settings (gate, provider, disabled scanners) stay authoritative; the file can't change them.
  Secrets detection cannot be disabled by the file (`secret.*` rules and the secrets scanner ignore `disabledRules` and
  severity lowering).
- **F39 false positive.** In the report, Reviewer or Admin marks an open finding "False positive" with a reason (required,
  at most 500 chars). Stored per repo by a match key: built-in = rule id + file + normalized line text; AI = category +
  file + normalized line text. The finding is waived at once (waived_by "false positive: <who>") and its thread set to
  `byDesign` with a short bot comment; later scans of any PR in that repo waive a matching finding before commenting
  (no thread is opened). Critical secrets can be marked only by an Admin. Admin, False positives lists them and can
  remove one (later scans then report it again). Audited. Secrets-scanner findings use "s|" + their fingerprint as the key
  (bound to an HMAC of the secret value), because their stored line is redacted: marking one never hides a different or
  rotated secret on the same line (decided 2026-12-18 after the F39 review).
  *Built.* Table `false_positives` (`004_false_positives.sql`), unique per `(repo_id, match_key)`. Key: built-in
  `b|<rule id>|<file>|<text>`, AI `a|<category>|<file>|<text>`, where text is `Anchoring.NormalizeLine` of the stored (secret-redacted)
  line text, or `title:<normalized title>` when a finding has no line text; the line number is not part of the key, so a moved line
  still matches. The form posts to `/scans/{id}/false-positive` (own page, Review policy, like re-scan); it sets the thread to
  `byDesign` and posts the comment first (if Azure DevOps fails nothing is stored, since an active thread would undo the waiver at
  the next sync), then stores the entry, waives the row (`false positive: <audit actor>`), audits `false-positive-add` and runs the
  same `GateRefresher` a human waiver goes through. In later scans `FalsePositiveKey.Apply` waives only new rows (id 0) before the
  gate and publishing, so no thread is opened (waived by `false positive (remembered for this repository)`); the report shows the
  reason by looking the key up. A row waived by a remembered key (no thread) is un-waived by the next scan of its PR once the entry is removed, and then gets a
  thread; a row marked by hand keeps its waiver because its thread is `byDesign` (a person's decision on that thread).
  **Open question for the owner:** the stored line text of a secret is redacted (`[REDACTED:github-token]`), so a secret's key
  matches any secret of the same rule on a same-shaped line of that file, not one specific value; a rotated real token there would
  be waived too. A value-bound alternative is the finding fingerprint (an HMAC of the value). Left as the spec says.
  Critical findings of the `secrets` scanner need an Admin. `/admin/false-positives`: repository filter, 50 per page, remove.
- **F40 trends.** Page per repo (linked from the start page and repo admin): last 12 weeks, per week: scans, pass rate,
  new findings by severity, findings fixed, AI input/output tokens and estimated cost when a price is configured per
  provider (`InputPricePerMillion`, `OutputPricePerMillion`, optional, currency-less). Charts are server-rendered HTML/CSS
  (CSP allows no inline script); tables as the accessible fallback. Viewer and up. Tokens and cost include the AI answers
  to `/ask` (F41, from `ask_replies`), which never count as scans.
  *Built:* `/repos/{id}/trends` (12 weeks, tiles for the last 4 weeks against the 4 before, SVG bar charts with attributes and CSS
  classes only because the CSP also forbids inline `style`, a table under each chart) and `/trends` (all enabled repos, last 4
  weeks, open findings, tokens). No migration was needed (`005_trends.sql` is not created). Weeks are grouped in SQL by the Monday of
  the ISO week of `finished_at` (UTC). Differences worth knowing: "fixed" has no timestamp in the schema, so a fixed finding counts in
  the week of the scan in `last_scan_id`; findings brought by older code (`existing=1`) are not counted as new or fixed; the cost uses
  the provider name each scan stored (falls back to the repo's/default provider when empty) and a week that also used an unpriced or
  removed provider shows "(partial)". Prices are entered in the AI provider form (Settings and the wizard) and saved as
  `PrScan:Providers:<name>:InputPricePerMillion` / `OutputPricePerMillion`; blank removes them. Retention clean-up deletes old scans and
  findings, so weeks older than `RetentionDays` can be incomplete.
- **F41 ask the AI.** A person replies in a PrScan finding thread with a comment that starts with `/ask` (`/ask why is
  this a problem?`). Picked up by a new service hook event "Pull request commented on" (same hook endpoint and secret)
  and by the poller as a fallback. PrScan answers in the same thread using the repo's provider, the finding, and the
  read-only code tools at the PR's latest commit; the answer is sanitized like all model text and marked as AI-written.
  Limits: 5 answers per thread, 50 per repo per day, question at most 2,000 chars, one answer per comment id (idempotent).
  Repos without AI get a one-line reply saying AI is off. The comment text is untrusted data. Audited as "ask".
  *Built (F41):* the hook event is `ms.vss-code.git-pullrequest-comment-event`; its payload keeps the repository and PR id
  under `resource.pullRequest` (not `resource.repository`) and the text under `resource.comment`. The hook queues
  (repo, PR) in memory when the comment starts with `/ask`, `AskWorker` (only the process holding the worker lock) re-reads
  the threads and answers; the poller queues every active PR as the fallback (a PR without finding threads costs no
  Azure DevOps call). Differences from the first plan: `ask_replies` is unique on (repo, PR, thread, comment), not on the
  comment id alone, because comment ids are only unique inside a thread; tokens are two columns (input, output) plus
  `kind` (answer, noai, limit, skipped, error). Only `answer` rows count against the limits. A limit notice is posted once
  per thread and UTC day; further comments over the limit are recorded silently and never answered later. A failed answer
  is recorded as `error` with one short reply and is not retried. Comments older than 24 h (by `publishedDate`; a comment without one is not answered) are ignored,
  which also covers the poller after the feature is switched on. The model gets the finding, the question (cut at 2,000
  chars, inside the random delimiter, any `<<<`/`>>>` broken) and the three read-only tools with at most 6 tool calls and
  100,000 tokens, ends with `submit_answer`; the answer is redacted, cut at 3,000 chars and passed through
  MarkdownSanitizer. The hook answers 202 like for the other events.
- **F42 notifications.** Per repo: email addresses and/or a Teams incoming webhook (Workflows URL) and which events:
  gate failed (default on), scan error (default on), passed after failing (default off). SMTP settings (host, port,
  STARTTLS, user, password, from) in Admin, Settings, stored in the encrypted settings file like other secrets; Teams
  webhook URLs are stored encrypted with Data Protection and never shown again. Sent by a background sender with
  retries; failures logged and shown on Admin, Health, and never block a scan. Message: repo, PR title and link, result,
  counts, report link; no finding text (it may contain code). A "Send test" button per repo.

### F38 built (2026-12-18)

`Scanning/RulesFile.cs` (parser, loader, apply step), user docs in `docs/RULES-FILE.md`. Differences and choices: no
migration; the rules-file status is stored as tagged lines (`@rules:`, `@info:`) in the scan's existing `warnings`
column, which `ScanRow.WarningList` hides. Secrets protection is by scanner (everything the secrets scanner reports) and
by any rule id starting `secret` (real secret rule ids are like `github-token`, not `secret.*`). `ignorePaths` applies to
the AI review and to the code, config, size and quality scanners but, like the default skip globs, not to the secrets
scanner. `aiInstructions` goes inside the PRDATA block of the user message (system prompt unchanged); the rules
fingerprint (ignorePaths + aiInstructions) joins the config hash. A target file that cannot be read for any reason other
than size counts as "none".

**F42 built (2026-12-18).** Where it differs from or adds to the bullet above:
- **MailKit 5.1.1** (pinned centrally, exact) instead of `System.Net.Mail.SmtpClient`, which Microsoft marks as not recommended for new
  development. `dotnet list package --vulnerable --include-transitive` is clean with it. The server certificate is checked against the
  Windows store with the library defaults; there is no bypass. Security is `StartTls` (default), `SslOnConnect` or `None`; `None` is
  accepted only for a loopback host unless `PrScan:Smtp:AllowInsecureNone` (a checkbox in Admin, Settings) is set. Config keys: `PrScan:Smtp:*`.
- **A stored SMTP password is used only for the host and user it was entered for** (same rule as the Azure DevOps token): the form and the
  "Send test email" button ask for it again when either changed, so the button cannot send the stored password to another server.
- **Teams format.** From Microsoft Learn, "Create incoming webhooks with Workflows for Microsoft Teams" (learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook,
  fetched 2026-12-18): POST JSON `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,"content":{AdaptiveCard}}]}`;
  message limit 28 KB (PrScan refuses to send more than 27,000 bytes). The card is Adaptive Card 1.2 with a title line, a FactSet (repository,
  pull request, open findings by severity) and Action.OpenUrl buttons for the report and the pull request. The PR title goes through the
  markdown sanitizer (links, HTML, mentions neutralized) and is cut at 200 characters; emails are plain text, never HTML.
- **Webhook URL rules.** https only (an http URL is accepted for a loopback host only with `PrScan:Notify:AllowHttpLoopbackWebhook`, which exists
  for tests); no user info; no redirects are followed; 10 s timeout (`PrScan:Notify:TimeoutSeconds`); the answer is read up to 8 KB and discarded.
  A plain `HttpClient`, not `IHttpClientFactory`, so no handler logs the URL (it carries a signature).
- **Flow.** `ScanProcessor` calls `Notifier.ScanEnded(scanId)` after a scan has a gate result (after publishing, also when publishing failed) and
  when it ends in an error; that is a non-blocking `TryWrite` on a bounded in-process channel (1,000; extra writes are dropped and logged).
  `NotificationHost` reads it and `NotificationSender` decides the event, builds one message and sends per channel, 3 attempts with
  backoff (2 s, 4 s; `PrScan:Notify:RetryBaseDelayMs`). Superseded and outdated scans never notify. "Passed after failing" means the previous
  finished scan of the same PR has status failed (a previous error does not count). Trial-mode scans notify like others (their gate result
  is real; the message says the PR status was not failed). The queue is not persisted: a restart loses messages that were still queued.
- **Dedupe** is the primary key `(scan_id, channel)` in `notify_sent`, claimed before sending, so a scan notifies a channel at most once, also
  after a re-publish. A crash between claim and send loses that one message (chosen over sending twice).
- **Tables** (migration 007): `repo_notify` (recipients, the Teams URL protected with Data Protection purpose `PrScan.Notifications.Teams.v1`,
  three toggles), `notify_sent`, `notify_status` (last outcome per repo and channel, shown on Admin, Health; messages hold no secret, only a
  fixed phrase such as "the webhook answered HTTP 500" or "the SMTP server answered 451"). Audit actions: `repo-notify` (counts, toggles, and
  Teams "set/replaced/cleared", never the URL) and `repo-notify-test`; SMTP changes are audited as `settings-change` with key names only.
- "Send test" on the repository page sends to the saved settings, never to what is typed in the form, and records its outcome like a real one.

## Security review (2026-12-18, ASVS level 2)

Four read-only reviews (auth and pages, Azure DevOps/git/secrets, AI pipeline, parsers and OSV). Fixed:
- Comments: the markdown sanitizer follows CommonMark openers (a backslash-escaped backtick, a mismatched backtick run, a fence
  whose info string has a backtick, a span across a fence line are not code); stray backticks become `&#96;`; `www.` links are put
  in code; the code-span regex has a 1 s timeout and falls back to treating everything as plain text.
- `known_id`: naming a waived id absorbs only a finding that is no worse than the waived one; naming any id never lowers its severity.
- Binary data in a file of no known binary type is listed as "not checked for secrets" (one NUL byte no longer hides a file).
- Size checks: block headers keep at most 200 characters, nesting deeper than 1000 stops the file (kept open, listed as skipped),
  added-line counts use prefix sums, Python block ends are found in one pass; cancellation is checked inside the loops.
- Dependency scan: each distinct blob is parsed once per commit; per-commit caps of 256 MB read and 2,000,000 package entries
  give a "not fully checked" warning; parsers honour cancellation; TOML arrays are joined without quadratic copying; versions
  accept ASCII digits only.
- AI: `read_file` lines are cut at 500 characters and the result at 64 KB; unknown tool names use the tool-call budget; the
  OpenAI-compatible answer is capped at 8 MB and a malformed answer is an `LlmException`; its BaseUrl must be https unless it is
  loopback or `AllowInsecureHttp` is set, and may not hold credentials.
- Web: denied access and failed hook sign-ins are logged (user, path, remote IP); the hook is rate limited per IP
  (`Ado:HookRequestsPerMinute`, default 60; requests with valid hook credentials get ten times that in their own partition,
  because the F41 comment event fires on every PR comment); audit entries carry the Entra object id; the production example sets `AllowedHosts`.

Accepted, not changed:
- A "fixed" verdict of the earlier-findings check needs only some change in the PR since the finding was last seen, not a change
  in its own file: a fix often lands elsewhere (a guard in a caller). The bot replies "Fixed in commit X: reason" on the thread, so a
  wrong close is visible.
- The model may file a security problem under `quality` (capped at medium, gates only with the repo's quality gate).
- No token cap per PR or per day beyond `MaxTotalTokens` per scan (user decision: no spending limits).
- Work item and PR references (`#123`) inside code spans are left as they are.
- One hook secret for all projects; sessions last 8 hours without an idle timeout; blobs over 16 MB are read one at a time.
- The DataDirectory permissions come from the install script's folder ACL.

## Direct packages
| Package | Reason | Licence |
|---|---|---|
| Anthropic.Foundry | Official client for Claude on Azure Foundry | Apache-2.0 |
| Microsoft.Data.Sqlite | Database access | MIT |
| Microsoft.AspNetCore.Authentication.OpenIdConnect | Entra ID sign-in | MIT |
| Microsoft.CodeAnalysis.CSharp | C# syntax tree for the quality rules | MIT |
| Microsoft.Bcl.Cryptography (version pin only) | The version that OpenIdConnect would pull in has a known vulnerability | MIT |
| Microsoft.AspNetCore.Mvc.Testing (tests) | In-process web tests | MIT |
| xunit.v3 (tests) | Test framework | Apache-2.0 |
