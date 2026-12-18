# Deploying PrScan on IIS

> **Status: written but not tested.** The install script and these steps were written on a Mac. Nothing here has been
> run on Windows, IIS, Entra ID or a real Azure DevOps Server. Run the script with `-WhatIf` first and expect to fix small
> things. The web app itself (setup wizard, sign-in flow, roles, pages) is covered by automated tests against fake servers.

## 0. What you need

- Windows Server with IIS and a site that has an HTTPS binding (certificate from your internal CA).
- **ASP.NET Core 10 Hosting Bundle** (not just the runtime), then `iisreset`. Check:
  ```powershell
  Test-Path "$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll"   # must be True
  dotnet --list-runtimes                                                       # must list Microsoft.AspNetCore.App 10.x
  ```
- **Git for Windows 2.31 or newer**, installed for all users (the scanner runs `git` as the app pool identity).
- IIS **Application Initialization** (`Install-WindowsFeature Web-AppInit`): lets the scan worker start after a restart
  without waiting for a request.
- A bot account in Azure DevOps with a token (step 4).
- An Entra ID app registration (step 2): only a redirect URI and a client secret.
- Network: the server reaches Azure DevOps, the AI provider (Foundry or your internal endpoint) and
  `login.microsoftonline.com` over HTTPS. Azure DevOps must reach the web app (step 5), or polling is used instead.

## 1. Build and install

On any machine with the .NET 10 SDK (restore uses the committed lock files):

```powershell
dotnet restore PrScan.slnx --locked-mode
dotnet publish src/PrScan -c Release -r win-x64 --self-contained false -p:RestoreLockedMode=true -o publish
```

Copy the `publish` folder and the `deploy` folder to the server. In an elevated **Windows PowerShell 5.1**:

```powershell
cd deploy
.\Install-PrScan.ps1 -PackagePath C:\build\publish -AppDir D:\apps\prscan -DataDir D:\prscan-data -WhatIf   # look first
.\Install-PrScan.ps1 -PackagePath C:\build\publish -AppDir D:\apps\prscan -DataDir D:\prscan-data
```

What it does (every step prints `[ok]`, `[skip]`, `[do]` or `[warn]`, and can be run again):

| Step | Detail |
|---|---|
| Checks | IIS module, Hosting Bundle, .NET 10 runtime, Git 2.31+, Application Initialization, package contents, site |
| Pool `PrScan` | No managed code, identity `IIS AppPool\PrScan` (or `-PoolIdentity CORP\svc-prscan$` for a gMSA), **start mode AlwaysRunning**, **idle time-out 0**, timed recycle off |
| Application | `/prscan` under the site, **preload enabled**, `/healthz` as the warm-up page |
| Backup | Stops the pool, copies `prscan.db`, `-wal` and `-shm` to `<DataDir>\backups\prscan-<time>` and checks the copy, and keeps the previous application files in `<DataDir>\backups\app-<time>`. Keeps the last 10 of each (`-KeepBackups`) |
| Files | Mirrors the publish folder into `AppDir`. `appsettings.Production.json` is never overwritten or deleted |
| Settings | Creates `appsettings.Production.json` from `appsettings.Production.example.json` only when missing. It holds only `PublicBaseUrl`, `DataDirectory`, `AllowedHosts` (and the optional `Osv` block); the host names are `FILL-IN` placeholders, replace them (the app refuses to start while one is left). An existing file keeps working with whatever it already holds (Entra, Azure DevOps and provider values there still apply, the browser settings win over them) |
| Permissions | Data folder: Administrators, SYSTEM and the pool identity (modify), nobody else. App folder: pool identity read and run. Settings file: pool identity read only |
| web.config | Stdout log in `<DataDir>\logs`, `ASPNETCORE_ENVIRONMENT=Production`, warm-up page |
| Check | Calls `http://localhost/prscan/healthz` (override with `-SmokeUrl`), then prints the `/setup` address and the path of `setup-code.txt` (the app writes that file when it starts for the first time, so it exists after the check) |

Why AlwaysRunning, idle 0 and preload: the scan worker is a background service inside the web app. If IIS stops an idle
pool, queued scans and polling stop with it.

An update is the same command with a new publish folder. Scans that were running are retried once after the restart.
To roll back: stop the pool, copy `<DataDir>\backups\prscan-<time>\*` (the database files) back into the data folder, copy
`<DataDir>\backups\app-<time>` (the previous application files, without the settings file) over `AppDir`
(`robocopy <DataDir>\backups\app-<time> <AppDir> /E`), then start the pool. If the script fails after it stopped the pool, it
starts the pool again when the application files are complete; if the file copy itself failed halfway, it leaves the pool stopped
and prints this rollback.

The script refuses to run when `AppDir` is not a PrScan folder (not empty and without `PrScan.dll`), is a drive root, is the site's own
physical path, or overlaps `DataDir` or the package folder, because it mirrors the package into `AppDir` and deletes anything else there.
It prunes only the backup folders it made itself (`prscan-<time>`, `app-<time>`).

## 2. Entra ID app registration (single tenant)

1. Entra admin center, App registrations, New registration. Name `PrScan`. **Supported account types: this organizational directory only.**
2. Redirect URI, platform **Web**: `<PublicBaseUrl>/signin-oidc`, for example `https://host.example.test/prscan/signin-oidc`.
   It must match `PrScan:PublicBaseUrl` plus `/signin-oidc` exactly (the setup page shows it). No other URI is needed (sign-out is local).
3. Certificates and secrets: new client secret. Keep the value for the setup page (it is shown once).
   Note the expiry date: sign-in stops when the secret expires; enter the new one under Settings (below).
4. Overview: note **Directory (tenant) ID** and **Application (client) ID** for the setup page.

No app roles are needed and none are used: PrScan keeps its own roles (below). If the enterprise application has *Assignment required*
switched on, only assigned people can reach PrScan at all, which is a good extra fence.

### Roles in PrScan

Everyone who signs in is a **Viewer**. An Admin changes roles and disables people under **Users** in the web app.

| Role | Can do |
|---|---|
| Viewer | See scans and reports |
| Reviewer | Everything a Viewer can, plus re-scan |
| Admin | Everything, plus repository settings, users, settings, health page and audit log |

The first person who signs in during setup becomes Admin; PrScan always keeps at least one enabled Admin. A role change applies on the
person's next request, also to their personal access tokens; a disabled person is signed out and their tokens stop working.

**Every Viewer can read the reports, including code lines, of ALL scanned repositories, whatever their Azure DevOps permissions are.** Only let people in who may see all of that code, and only enable repositories whose code they may see.

## 3. Setup in the browser

After the install script, open `<PublicBaseUrl>/setup`. Until sign-in is configured, PrScan answers only `/setup`, `/healthz` and static files
(everything else redirects to `/setup`; the hook and `/mcp` answer 503), and the scan worker stays idle.

1. **Setup code.** On first start the app writes a one-time code to `<DataDir>\setup-code.txt` (the data folder is only readable by
   Administrators, SYSTEM and the pool identity). Enter it on `/setup`. Wrong attempts are rate limited (10 per 10 minutes per address) and logged.
   It proves you can read the server's disk, so nobody who merely reaches the page can plant their own tenant.
2. **Microsoft Entra.** Tenant ID, Client ID and Client secret (from step 2). The page shows the redirect URI to register.
   Saving restarts PrScan; then **sign in**. The first person who signs in with the code entered in the same browser becomes the Admin, and the
   setup code file is deleted.
3. **AI provider** (Admin): Azure Foundry (resource name, API key, model or deployment names) or an OpenAI-compatible endpoint such as Strata
   (base URL ending in `/v1`, API key). Add several and pick a default, or choose **No AI** (the built-in scanners still run). *Test connection* lists models.
4. **Azure DevOps** (Admin): collection URL, the bot's token (step 4), the hook user and password. An empty hook password is generated and shown once:
   copy it into the service hook (step 5). *Test connection* reads the bot's identity and lists repositories.
5. **Done**: links to Repositories, Health and the developer guide.

Every save is audited (key names only, never values) and restarts PrScan for a moment (IIS starts it again on the next request).
Secrets are stored encrypted in `<DataDir>\settings.protected` with the same Data Protection key ring as the sign-in cookies
(DPAPI, machine scope) and are never shown again: leave a secret field empty to keep it.
**Admin, Settings** shows the same forms later (rotate the client secret, change the provider, and so on).

Values from the browser win over `appsettings.Production.json` and the environment. A provider that an older settings file still defines
cannot be removed in the browser; delete it from that file. If `settings.protected` cannot be decrypted (keys restored from another machine,
folder damaged) the app refuses to start instead of falling back to setup; restore `<DataDir>\keys` or delete the file and run setup again.

### `appsettings.Production.json`

Only what the app needs to start:

- `PublicBaseUrl`: the address people open, including the application path, `https` only.
- `AllowedHosts` (top level, outside `PrScan`): the host name from `PublicBaseUrl` (no scheme or path) plus `localhost`, separated by `;`. `localhost` is needed by the IIS warm-up and the install script's final check. Requests with another `Host` header are refused; the app does not start while a `FILL-IN` placeholder is left.
- `DataDirectory`: the same folder as `-DataDir`.
- Optional: `PrScan:Ado:HookRequestsPerMinute` (default 60): the hook is rate limited per remote address, and Azure DevOps Server posts every project's hooks from one address. Requests with the hook credentials get ten times this (600 a minute by default), because the "Pull request commented on" subscription posts on every comment. Raise it if many PRs are pushed at once; a refused hint is not lost, because polling picks the PR up.
- Optional: the `Osv` block (next section).

Older installs that still have `Entra`, `Ado` and `Providers` here keep working. Do not commit this file.

## 3b. Vulnerability database (dependency scanner)
The dependency scanner checks libraries against a local copy of the OSV database. Without it, dependencies are **not checked**:
the summary comment and the report say so, and the scan does not fail.

- **Enable it:** set `PrScan:Osv:Enabled` to `true` (see the `Osv` section in `appsettings.Production.json`). The app downloads the
  archives about once a day and swaps each database in only after it was validated. `Ecosystems` limits what is downloaded.
- **Outgoing host:** HTTPS to `osv-vulnerabilities.storage.googleapis.com` (port 443). Redirects to other hosts are refused.
- **Disk space** under `{DataDirectory}\osv`: npm about 70 MB and PyPI about 40 MB as a database, the other ecosystems less.
  The npm download is about 225 MB and is a temporary file during the update, so keep at least 1 GB free.
- **No internet access:** put the archives in a folder as `{Ecosystem}\all.zip` (for example `npm\all.zip`, `PyPI\all.zip`, taken from
  `https://osv-vulnerabilities.storage.googleapis.com/{Ecosystem}/all.zip` on another machine) and set `PrScan:Osv:LocalFolder` to it.
  Nothing is downloaded then; replace the zip files when you want newer data and use **Update vulnerability databases now** on the Health page.
- **Check:** the Health page lists one item per ecosystem with its age and advisory count. Missing or older than `StaleAfterDays` is a
  problem. With `Enabled` false and no `LocalFolder` it says "switched off", and the update button does nothing.

## 3c. Notifications (email and Teams)

PrScan can tell people when a scan fails the gate, ends in an error, or passes after failing. Nothing is sent until you set it up.

- **Email.** Admin, Settings, Email: the host of your SMTP relay, its port (587 with StartTls, or 465 with SslOnConnect), an optional
  user and password (the password is stored encrypted and never shown again) and a from address that the relay accepts. The relay's
  TLS certificate must be trusted by the Windows certificate store of the server: PrScan has no switch to skip the check. Security
  `None` (clear text) is accepted only for a relay on this machine, or when you tick the explicit box. Use "Send test email" before saving.
  If the relay allows mail from the server without a login, leave user and password empty. The same values can be set in
  `appsettings.Production.json` under `PrScan:Smtp` (`Host`, `Port`, `Security`, `User`, `Password`, `From`).
- **Teams.** In Teams open the Workflows app, make a workflow from "Post to a channel when a webhook request is received", pick the channel and
  copy the web address it shows. It is an https address that contains a signature: treat it like a password. Paste it on the repository page
  (Admin, Repositories, the repository, Notifications). It is stored encrypted, never shown again, and "Send test" posts a test card.
  The server must reach that host over https (outbound firewall or proxy rules).
- Pick the events and the addresses per repository there too. A message holds the repository, the pull request title and link, the result, the
  number of open findings by severity and the report link; never finding text.
- Failures are retried three times and then shown on Admin, Health (per repository and channel); they never stop or fail a scan.

## 4. Bot account (Azure DevOps)

Create a service account that can read the repositories you scan. Create a personal access token for it with
(names may differ slightly by version, verify on your server): Code (read), Code (status), and Pull Request Threads (read and write).
Enter it in the setup wizard (Azure DevOps step) or under Admin, Settings. It is only sent to the Azure DevOps host and never to an AI provider.

## 5. Service hook

In each project: Project settings, Service hooks, Create subscription, **Web Hooks**.
Create two subscriptions, trigger **Pull request created** and **Pull request updated** (all branches you want scanned).

Optional third subscription for "ask the AI": trigger **Pull request commented on**, same URL and credentials. A person who replies
`/ask <question>` in a PrScan finding thread then gets an answer in that thread (at most 5 per thread and 50 per repository per UTC day;
repositories with the AI review switched off answer that the AI is not enabled). Without this subscription the poller
(`PrScan:Ado:PollSeconds` above 0) still finds the question, just later. The hook only queues the pull request; the text of the
comment in the payload is never used, the thread is read again from Azure DevOps. Comments older than 24 hours are never answered.

- URL: `<PublicBaseUrl>/hooks/azure-devops`
- Basic authentication user name and password: the hook user and the hook password from the Azure DevOps step (the password is shown once when it is generated)
- Resource details to send: All. Only the repository id and PR id are used; everything else is re-read from Azure DevOps.

Test it from the subscription page. If Azure DevOps refuses to call an internal address, leave the hook out: with
`PrScan:Ado:PollSeconds` above 0 the app polls every enabled repository instead.

## 6. First sign-in and first repository

1. Finish the setup in the browser (step 3). Open `<PublicBaseUrl>/`, signed in as the Admin who did the setup.
2. Repositories, **Refresh list from Azure DevOps**, open a repository, tick enable, choose the provider and gate level, save.
3. Open a PR in that repository. A scan should appear on the start page within a minute.
4. When results look good, make the status required (below).

**Branch policy:** Repos, Branches, the target branch, Branch policies, Status checks, Add. Pick `prscan/ai-scan`.
Start with *Optional*; make it *Required* once the results are trusted. Turn on "Reset status whenever there are new changes".

## 7. Certificates

- **IIS site certificate:** issue it from your internal CA and bind it to the site. Developers' machines trust it through
  the usual group policy.
- **App trusts Azure DevOps and the AI endpoint:** the app uses the Windows certificate store, and so does Git
  (`http.sslBackend=schannel`). Import your internal root and issuing CA certificates into *Local Machine, Trusted Root
  Certification Authorities* (and *Intermediate*) on the server:
  ```powershell
  Import-Certificate -FilePath C:\certs\internal-root-ca.cer -CertStoreLocation Cert:\LocalMachine\Root
  ```
  There is no setting that turns certificate checks off, by design.
- **Azure DevOps trusts the app:** the same root CA must be trusted by the Azure DevOps server for the service hook call.

## 8. Logs and where things are

| What | Where |
|---|---|
| App log (structured JSON) | `<DataDir>\logs\stdout_<time>_<pid>.log`, one file per process start. Old files are not removed automatically |
| Startup failures before the log exists | Windows Event Viewer, Windows Logs, Application (source *IIS AspNetCore Module V2*) |
| Database | `<DataDir>\prscan.db` (SQLite, WAL) |
| Backups made by the script | `<DataDir>\backups` |
| Git copies of repositories | `<DataDir>\repos` (bare, no working tree) |
| Data protection keys (sign-in cookies) | `<DataDir>\keys`, DPAPI-protected (machine scope) on Windows |
| What people did | Web app, Admin, Audit log |
| Is it healthy | Web app, Admin, Health; `/healthz` answers only `ok` |

Logs never contain tokens or passwords. They can contain repository and file names.

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| 500.19 / 0x8007000d | ASP.NET Core Module missing | Install the Hosting Bundle, `iisreset` |
| 500.30 at startup, log names a `PrScan:...` setting | A setting is mistyped or still `FILL-IN` | Fix `appsettings.Production.json` (or the value under Settings if the app still starts), recycle the pool |
| Sign-in loops back to the error page | Redirect URI does not match, wrong secret, wrong tenant | Compare `<PublicBaseUrl>/signin-oidc` with the registration; check the audit log for `signin-failed` |
| Everything redirects to `/setup` | Sign-in is not configured yet (setup mode) | Open `/setup`, enter the code from `<DataDir>\setup-code.txt` |
| "No access" after sign-in | The person's account has no PrScan role (only possible for a manually edited user) | An Admin sets a role under Users |
| Nobody can finish setup: no setup code file | The file is written at first start and deleted after the first Admin; an install that already has Entra values but no Admin writes it again at the next start | Restart the pool, read the file, open `/setup` |
| App stops at start naming `settings.protected` | The Data Protection keys do not match that file | Restore `<DataDir>\keys` or delete `settings.protected` and run setup again |
| Scans stay queued | Worker not running (pool idle or stopped), or another process holds the worker lock | Pool start mode AlwaysRunning, Health page, restart the pool |
| Health says Azure DevOps or a provider fails | Certificate not trusted, firewall, wrong token | Step 7, check the token expiry |
| Cookies lost after every restart | Data protection keys not persisted | The data folder must be writable by the pool identity |
| Permission errors in the log | ACLs too tight after changing the identity | Rerun the script; it resets the permissions |
