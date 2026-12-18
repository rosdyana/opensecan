# AI PR scanner for Azure DevOps Server: plan

Internal tool. A PR is opened in Azure DevOps, built-in scanners and an AI model review it, the PR gets
comments and a pass/fail status, and the full report opens in an internal web app.

The scope of Milestone 1 is locked (2026-12-17). New ideas go to Milestone 4 or the ideas list.
Technical details are in [DESIGN.md](DESIGN.md).

## Build order

| Stage | Content | Features | State |
|---|---|---|---|
| A | Scan engine: queue, Azure DevOps, Git, AI providers, comments, status | F1-F23, F30-F32, F54-F58 | Done, tested on simulated servers only |
| A2 | Smart scan, built-in scanners, quality and slop rules, AI extras | F59-F76, F80-F84 | Done, tested on simulated servers only |
| B | Sign-in, roles, web pages, IIS install, setup wizard | F24-F29, F33, F51-F53, F77-F79 | Done except F24 and F33, which need the real server and Windows |
| C | First run on the real server, in trial mode | Checklist below | Waiting for the server |
| M2 | MCP server and `/fix-pr` | F43-F50 | Done, checked with Claude Code against a local app |
| M3 | Azure DevOps extension | F34-F37 | built 2026-12-18, not yet run in Azure DevOps |
| M4 | Rules file, false positives, trends, ask the AI, notifications | F38-F42 | built 2026-12-18, tested on simulated servers only |

A feature is ticked only after its code is reviewed and its tests pass.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Host | ASP.NET Core 10 on Windows/IIS | Same setup as SatuVault |
| AI providers | Claude on Microsoft Foundry (official C# SDK), or any OpenAI-compatible endpoint such as the internal Strata server | Local LLM keeps code inside the network; no Docker, Node or Claude CLI on the server |
| Sign-in | Microsoft Entra ID (OIDC), single tenant | Same as SatuVault |
| Roles | Admin, Reviewer, Viewer | See Roles below |
| Model | Setting; default `claude-opus-5-5` | Must match the Foundry deployment name |
| Storage | SQLite | No database server to run |
| Trigger | Service hook, with polling as fallback | Server may refuse webhooks to internal addresses |
| Where scans run | In the app, not in a pipeline | PR authors can edit pipeline YAML, which could expose keys or fake a pass |
| PR code | Read only, never built or executed | PR content is untrusted |
| Certificates | Trusted through the Windows certificate store | No "accept any certificate" option |
| Auto-fix | On the developer's PC, through MCP and Claude Code | Developer reviews and tests; the server needs no write access to code |
| Built-in scanners | Our own, inside the app, run before the AI | Repeatable results that do not depend on AI |
| Provider per repo | Foundry, Strata or no AI | Replaces a model comparison feature |
| Spending | No budget feature | Not needed; per-scan limits (F13) stay as protection against runaway scans |
| Waiving | Anyone who can close the comment in Azure DevOps | Chosen for convenience; the report shows who did it |
| Versions | .NET 10 LTS (support ends 2028-11-14), stable packages only, pinned and audited | Safe, long-lived base |
| Extension | Private `.vsix`, uploaded to our own server | No Marketplace publishing |

## Features

### Milestone 1: the app

**Trigger and queue**
- [x] F1 Service hook endpoint for PR created and updated, protected by a secret
- [x] F2 Polling fallback, interval configurable
- [x] F3 Hook payload is only a hint; the PR is always re-read from Azure DevOps
- [x] F4 Durable job queue: survives restarts, one active scan per PR, configurable parallel scans
- [x] F5 A new push cancels the older scan of that PR
- [x] F6 Draft PRs skipped by default (configurable)
- [x] F7 Repo allowlist: only listed projects/repos are scanned

**AI scan**
- [x] F8 Reviews changed code for bugs, security, performance and maintainability
- [x] F9 The AI can read related code through three tools: read file, search, list folder; all locked to the scanned commit of that repo
- [x] F10 Each finding has severity, category, file, line, explanation and suggested fix
- [x] F11 Findings are validated against a fixed schema and the real diff
- [x] F12 The AI skips lock files, generated files and binaries; the report lists what was skipped (the dependency
  scanner still reads lock files)
- [x] F13 Limits per scan: diff size, tokens, tool calls and time
- [x] F14 PR text and code are treated as data, so instructions hidden in them are not followed

**Result in Azure DevOps**
- [x] F15 PR status: `pending`, `succeeded`, `failed` or `error`, linked to the report
- [x] F16 Configurable gate per repo; default: any critical or high finding fails, except quality findings (F75)
- [x] F17 Timeouts, oversized PRs and AI failures post `error`, never `succeeded`
- [x] F18 Inline comment on the exact changed line for each finding
- [x] F19 One summary comment: result, counts, report link
- [x] F20 Re-scan updates existing comments, no duplicates
- [x] F21 Comment threads are resolved when the finding is fixed
- [x] F22 A thread closed by a person as "won't fix" or "by design" stays closed and stops counting in the gate
- [x] F23 Results for an outdated commit are never posted
- [ ] F24 Merge blocking through a required-status branch policy (set in Azure DevOps; steps in deploy/DEPLOY-IIS.md section 6, done on the real server)

**Web app**
- [x] F25 Report page: result, findings by severity, code snippets, skipped files, duration, token use
- [x] F26 Scan list, filtered by repo, status and date
- [x] F27 Re-scan button
- [x] F28 Microsoft Entra ID sign-in
- [x] F29 Health page: Azure DevOps, AI providers, Git, queue, and age of the vulnerability database
- [x] F77 Repo settings page: enable, AI provider or built-in only, gate level, scanners on/off, quality gate,
  trial mode, draft PRs
- [x] F78 Report separates built-in and AI findings, and lists rejected, waived, fixed and report-only findings
- [x] F79 Light and dark mode (follows the system setting), works under an IIS sub-path (HardeningTests)

**Roles**
- [x] F51 Three roles, enforced on the server for every page and action
- [x] F52 Roles are kept in PrScan (users table, managed under Admin, Users); a new person is a Viewer. Entra app roles are no longer used (see DESIGN.md, setup wizard)
- [x] F83 Setup wizard after install: one-time setup code, Entra (tested against Microsoft before saving), AI providers
  with Test connection and model list, Azure DevOps with Test connection; settings stored encrypted, editable later under
  Admin, Settings. Checked in a browser locally; not yet run on IIS or against real Microsoft, Foundry, Strata or ADO
- [x] F53 Audit log: sign-ins, re-scans, settings changes

| Action | Viewer | Reviewer | Admin |
|---|---|---|---|
| View scans and reports | yes | yes | yes |
| Re-scan | | yes | yes |
| Repos, gate, provider settings, health, audit log | | | yes |

**AI providers**
- [x] F54 Provider interface with two implementations: Foundry and OpenAI-compatible (`/v1/chat/completions` with tool calls)
- [x] F55 Default provider, with an override per repo, so sensitive repos can stay on the local LLM
- [x] F56 No silent fallback between providers: a failed local scan posts `error` and never sends code to the cloud
- [x] F57 Per-provider context size, output limit and timeout; large PRs are reviewed in batches that fit
- [x] F58 The report shows which provider and model produced it

**Built-in scanners (no AI)**
Run first, inside the app, with repeatable results. Nothing is sent anywhere.
- [x] F59 Scanner interface, so more scanners can be added; each can be switched on or off per repo
- [x] F60 Secrets: passwords, tokens, API keys, private keys, connection strings. Values are masked in comments
  and reports, and redacted from everything sent to the AI
- [x] F61 Vulnerable dependencies, like WhiteSource/Mend: package, version, CVE, severity, fixed version. Reads
  NuGet, npm, PyPI, Maven and Go manifests and lock files, including transitive packages when a lock file exists
- [x] F62 Local copy of the OSV vulnerability database, refreshed daily, or imported from a file if the server
  has no internet access. The report shows its age
- [x] F63 Code rules: SQL built by string joining, disabled TLS checks, weak crypto, unsafe deserialization,
  command execution, empty catch blocks, debug leftovers, merge conflict markers
- [x] F64 Config rules: Dockerfile, Kubernetes, appsettings/web.config, pipeline YAML
- [x] F65 Size rules: very large files and functions, high complexity, duplicated blocks inside the PR
- [x] F66 Only problems the PR introduces can fail it; existing ones in touched files are report-only
- [x] F67 "Built-in only" mode per repo: no AI at all
- [x] F68 Built-in findings go to the AI as known, so it does not report them twice

**Code quality and AI slop**
Language priority for all rules: JavaScript/TypeScript, then C#, then Python.
- [x] F72 Built-in quality rules: unused code left behind, swallowed errors, `any`/`@ts-ignore`/`eslint-disable`
  and `#pragma warning disable` without a reason, un-awaited promises and `async void`, blocking on async code,
  mutable default arguments, bare `except`, magic numbers, skipped or focused tests
- [x] F73 Built-in slop rules: leftover chat text, "rest of the code here" and "in a real implementation"
  placeholders, stub functions, comments that only repeat the code, tests that assert nothing
- [x] F74 AI quality review: needless abstraction or wrappers, code that duplicates a helper already in the repo,
  pointless null checks and try/catch, dead options, style that differs from the surrounding code
- [x] F75 Quality findings never fail a PR by default; a repo can opt in
- [x] F76 At most 10 quality comments per PR, most important first; the rest appear only in the report

**Smart scan**
- [x] F80 Large PRs are split into parts and reviewed in parallel, with a configurable limit per provider
- [x] F81 Lock files of any size: read as data in a stream, old and new package lists compared, changed packages
  checked in parallel against the local vulnerability database. No AI
- [x] F82 After a new push, only files changed since the last scan are reviewed again; results for unchanged files
  are kept. A manual re-scan, or a changed target, provider, model or rule set, reviews everything
- [x] F83 Separate check of every open earlier finding: the AI gets the finding with the old and new code, and must
  answer fixed, present or unsure with a reason. Unsure stays open
- [x] F84 "Resolved" by a developer is a claim that the next scan verifies: confirmed, it stays resolved; still
  present, the bot reopens it once and replies with the reason

**AI extras**
- [x] F69 Second AI check of each critical or high AI finding before it can fail the PR; rejected ones are
  listed in the report
- [x] F70 PR summary: what changed and which areas are risky, in the summary comment
- [x] F71 Trial mode per repo: scans and comments, but the status never fails

**Operations**
- [x] F30 Secrets stay out of git, logs and prompts; the Azure DevOps token is never sent to any AI
- [x] F31 PR code is read from Git objects and never checked out to disk; old reports removed after a configurable number of days
- [x] F32 Interrupted scans are retried once on startup, then marked `error`
- [ ] F33 IIS install script and guide, including certificates, bot account, service hook and branch policy
  (written, not yet tested on Windows)

### Milestone 2: MCP server for Claude Code
Built into the same app, at `/mcp` over HTTPS. Fixes happen on the developer's PC, never on the server.
- [x] F43 Tool: find the PR for the current repo and branch
- [x] F44 Tool: get a PR's result and open findings (file, line, explanation, suggested fix, scanned commit)
- [x] F45 Tool: get one finding in full
- [x] F46 Tool: request a re-scan and read its progress
- [x] F47 Personal access tokens, created and revoked in the web app, stored hashed, with expiry
- [x] F48 No tool can waive a finding, change the gate or set a PR status
- [x] F49 A `/fix-pr` command for Claude Code: get findings, check each is real, fix, run tests, show the diff
- [x] F50 Setup guide for developers, including certificate trust

  Checked 2026-12-18 with Claude Code against the local app over HTTPS with a self-signed certificate
  (`NODE_EXTRA_CA_CERTS`): tokens made and revoked in the web page, the read tools, a Viewer refused a rescan, a revoked
  token and a cookie got 401. Not yet run: `find_pull_request` and `request_rescan` against a real Azure DevOps Server,
  `/fix-pr` on a real PR, and the Windows certificate steps of the guide.

### Milestone 3: Azure DevOps extension
- [x] F34 **AI Scan** tab on the PR: result, findings, report link (built; not yet run in Azure DevOps)
- [x] F35 Re-scan button in the tab: anyone who can read the PR may queue it, the tab refreshes until the result is in (built, not yet run in Azure DevOps)
- [x] F36 Page under Repos listing recent scans (built; not yet run in Azure DevOps)
- [x] F37 `.vsix` build script and upload guide (docs/EXTENSION.md)
  - Trial checks on the real server: Azure DevOps Server version (Help, About); the upload menu path; that the tab finds the
    pull request id (the SDK sample does not show it); SDK 5.0.0 on-prem (fallback 4.2.0, no code change); the extension
    frame's origin for `PrScan:Extension:AllowedOrigins`; that PrScan accepts the user's token; CSP violations in the console

### Milestone 4: later
- [x] F38 Per-repo rules file, read from the target branch so a PR cannot weaken its own rules
- [x] F39 Mark as false positive, remembered for that repo
- [x] F40 Trends per repo: findings, pass rate, token cost
- [x] F41 Reply to a comment to ask the AI about a finding (built; not yet run against a real Azure DevOps Server)
  - Trial checks on the real server: the "Pull request commented on" hook arrives with the documented payload and is accepted
    (202); a person's `/ask ...` reply in a finding thread is answered once, marked as AI-written, with no mention or link
    that notifies anyone; the poller alone (hook switched off) answers within one poll; an edited comment does not give a
    second answer; the bot's PAT can post a comment in the thread (Pull Request Threads read and write); the answer can
    read code at the PR's latest commit (the bare repo fetch works from the ask worker); a repo with the built-in checks
    only answers "AI is not enabled"; the 6th question in a thread gets the limit notice once. The queue is in memory: a
    hook that arrives when the process does not hold the worker lock, or just before a restart, is lost, so with
    `PollSeconds=0` such a question is never answered; keep polling on (check that a question is answered after a restart);
    after turning the comment event on, check the IIS log for hook 429 answers on busy days
- [x] F42 Email or Teams notification (built; not yet run against a real relay or Teams)
  - Trial checks on the real server: the SMTP relay (port, security, whether it needs a login, that the from address is accepted and
    that its certificate is trusted by Windows); "Send test email" and a real gate failure arriving in an inbox; a Teams Workflows
    webhook created from "Post to a channel when a webhook request is received": that "Send test" shows the card in the channel, that
    the outbound https from the server reaches `*.logic.azure.com` or the host the URL names; the card looks right on desktop and phone

### Ideas, not planned yet
- Licence check for libraries (the other half of what WhiteSource does)
- Per-repo access, so a Viewer sees only some repos
- More languages with full rule coverage
- Adding an external rule engine such as Opengrep as one more scanner

## Not included
- Full-repository scans, code coverage, repository-wide duplication metrics
- Spending limits, work item checks, side-by-side model comparison
- Fixing code or pushing commits from the server (developers fix locally through MCP)
- Approving, completing or rejecting PRs
- GitHub or GitLab

## Known limits
- AI results vary between runs and can miss bugs. Start with the status optional, and make it
  required once results are trusted.
- Anyone who can comment can close a thread, so F22 also lets a PR author waive a finding.
  The report shows who closed it.
- Finding text derives from PR content, which is untrusted. Developers should keep Claude Code's
  permission prompts on and review the diff before pushing.
- Local models usually find less and report more false positives than Claude, and tool calling
  varies by model. Compare both on the same PRs before making a local-model status required.
- Every Viewer can see reports, including code snippets, for all scanned repos.
- Dependency results cover libraries declared in the repo, not what is installed on servers.
- Waiving happens in Azure DevOps by closing the comment, so it follows Azure DevOps permissions,
  not the roles here.
- Slop rules judge the code, not who wrote it. There is no reliable way to prove that code is AI-written, so
  the tool never claims that.
- Code rules match patterns and do not follow data through the program. They are fast and repeatable but
  shallower than the AI review.
- Removing a secret in a later commit does not make it safe, because it stays in Git history. It must be replaced.

## To verify on the real server
1. Exact Azure DevOps Server version, and the REST API version it accepts (default setting 7.1)
2. Service hook can reach the app's internal address; otherwise use polling
3. Uploading a private `.vsix` at `/_gallery/manage`
4. PR tab extension point works on this version
5. IIS server can reach the Foundry endpoint over HTTPS
6. Foundry deployment name, and whether it is Hosted on Azure
7. Strata: base URL, model name, context size, and that tool calling works
8. Entra app registration (redirect URI and client secret only, no app roles), and HTTPS from the server to login.microsoftonline.com
9. HTTPS from the server to osv-vulnerabilities.storage.googleapis.com; otherwise import the database from a file
10. Foundry and Strata results on the same real PRs, before making the status required

## Prerequisites
- .NET 10 Hosting Bundle and Git for Windows on the IIS server
- App pool always running, idle timeout 0
- Bot account token: read code, post PR comments and statuses
- Azure DevOps and app servers trust each other's certificates

## Testing
Simulated Azure DevOps, Foundry and OpenAI-compatible servers cover the full flow: new PR, re-scan, new push during a
scan, fixed finding, closed thread, oversized PR, AI timeout, app restart and hostile PR content.
The first live run is on the user's server.
