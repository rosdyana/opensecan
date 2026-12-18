# PrScan

Automatic pull request scanner for **self-hosted Azure DevOps Server**. When a PR is opened or updated, PrScan scans it
with its own built-in scanners and, if enabled, an AI model. It then posts comments on the PR, sets a pass/fail status
and keeps the full report in its web app.

> **Status:** all planned features are built and tested against simulated servers (about 1200 tests). They have not yet
> run against a real Azure DevOps Server, SMTP server or Teams. The checklist for that is in [docs/PLAN.md](docs/PLAN.md).

## What it does

- **Built-in scanners**, which run before any AI and give the same result every time:
  - secrets, with the values redacted;
  - vulnerable dependencies, with the version that fixes them (OSV data);
  - code, config and size rules;
  - quality and "AI slop" rules.

  Languages: JS/TS first, then C#, then Python.
- **AI review (optional, chosen per repo):** Claude on Microsoft Foundry, any OpenAI-compatible endpoint, or no AI.
- **Smart scan:** only changed files are scanned. Issues are tracked across pushes as fixed or reopened.
- **On the PR:**
  - comment threads and a `prscan/ai-scan` status;
  - an Azure DevOps extension with a PrScan tab, which anyone who can read the PR can rescan from;
  - `/ask` replies, so you can ask the AI about a finding in its thread.
- **Web app:**
  - reports and trends;
  - false-positive marking;
  - a per-repo `.prscan/rules.json` file;
  - email and Teams notifications;
  - Entra ID sign-in, with Admin, Reviewer and Viewer roles kept inside PrScan;
  - a setup wizard.
- **MCP server and `/fix-pr`:** a developer's Claude Code reads the findings and fixes them on their own PC. The server
  never writes code.

PR code is treated as untrusted: it is only read, never built or run.

## Stack

- ASP.NET Core 10 (Razor Pages) on Windows/IIS, with SQLite in WAL mode.
- Packages are pinned centrally in `Directory.Packages.props`, with lock files.
- Tests use xunit v3.
- The extension is plain TypeScript bundled with esbuild. Its only runtime dependency is `azure-devops-extension-sdk`.

## Layout

| Path | Content |
|---|---|
| `src/PrScan` | The app: `Ado/`, `Git/`, `Ai/`, `Scanners/`, `Scanning/`, `Data/`, `Auth/`, `Mcp/`, `Notifications/`, `Pages/` |
| `tests/PrScan.Tests` | Tests |
| `extension/` | Azure DevOps extension (PR tab) |
| `deploy/` | IIS install guide and script, example production settings |
| `docs/` | Plan, design, extension, rules file, developer setup |

## Build and test

Needs the .NET SDK 10.0.301 or newer (see `global.json`) and `git` on the PATH.

```bash
dotnet restore --locked-mode
dotnet build
dotnet test
```

Extension:

```bash
cd extension
npm ci
npm run typecheck
PRSCAN_URL=https://your-prscan-host npm run package   # writes ../out/*.vsix
```

## Docs

- [deploy/DEPLOY-IIS.md](deploy/DEPLOY-IIS.md): install on IIS, set up Entra ID, the bot account, the service hooks
  and notifications.
- [docs/PLAN.md](docs/PLAN.md): features, decisions and the checklist for trial runs on the real server.
- [docs/DESIGN.md](docs/DESIGN.md): technical design.
- [docs/EXTENSION.md](docs/EXTENSION.md): build, upload and install the Azure DevOps extension.
- [docs/RULES-FILE.md](docs/RULES-FILE.md): the `.prscan/rules.json` format.
- [docs/DEVELOPER-SETUP.md](docs/DEVELOPER-SETUP.md): connect Claude Code through MCP and use `/fix-pr`.

Secrets belong in `appsettings.Production.json` or environment variables. Git ignores that file; never commit it.

## License

[Apache License 2.0](LICENSE). Contributions are welcome. If you redistribute this project or build on it, keep the
[NOTICE](NOTICE) file (credit to the original author) and the license, and state the files you changed.
Contributions sent to this repository are accepted under the same license.
