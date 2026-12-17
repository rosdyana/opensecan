# Deploying PrScan on IIS

> **Status: written but not tested.** The install script and these steps were written on a Mac. Nothing here has been
> run on Windows, IIS, Entra ID or a real Azure DevOps Server. Run the script with `-WhatIf` first and expect to fix small
> things. The web app itself (sign-in flow, roles, pages) is covered by automated tests against fake servers.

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
- An Entra ID app registration (step 2).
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
| Settings | Creates `appsettings.Production.json` from `appsettings.Production.example.json` only when missing. Secrets and the Entra ids are empty or `FILL-IN` in it, so the app refuses to start until you fill them in (the host names are placeholders too: replace them as well) |
| Permissions | Data folder: Administrators, SYSTEM and the pool identity (modify), nobody else. App folder: pool identity read and run. Settings file: pool identity read only |
| web.config | Stdout log in `<DataDir>\logs`, `ASPNETCORE_ENVIRONMENT=Production`, warm-up page |
| Check | Calls `http://localhost/prscan/healthz` (override with `-SmokeUrl`) |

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
   It must match `PrScan:PublicBaseUrl` plus `/signin-oidc` exactly. No other URI is needed (sign-out is local).
3. **App roles**: create three, allowed member types *Users/Groups*, enabled. The **Value** must be exactly:
   `Admin`, `Reviewer`, `Viewer` (case sensitive).
4. Certificates and secrets: new client secret. Copy the value into `PrScan:Entra:ClientSecret` (it is shown once).
   Note the expiry date: sign-in stops when the secret expires.
5. Overview: copy **Directory (tenant) ID** and **Application (client) ID** into `PrScan:Entra:TenantId` and `ClientId`.
6. Enterprise applications, PrScan, Properties: **Assignment required = Yes**. Users and groups: assign people to a role.
   A user without an assigned role cannot sign in; if a role is removed the web app shows "No access".

| Role | Can do |
|---|---|
| Viewer | See scans and reports |
| Reviewer | Everything a Viewer can, plus re-scan |
| Admin | Everything, plus repository settings, health page and audit log |

**Every user with the Viewer role can read the reports, including code lines, of ALL scanned repositories, whatever their Azure DevOps permissions are.** Only give the role to people who may see all of that code, and only enable repositories whose code they may see.

Role changes in Entra apply at the user's next sign-in. A session lasts at most 8 hours.

## 3. Settings

Edit `<AppDir>\appsettings.Production.json` (the script created it from the example). Keys:

- `PublicBaseUrl`: the address people open, including the application path, `https` only.
- `AllowedHosts` (top level, outside `PrScan`): the host name from `PublicBaseUrl` (no scheme or path) plus `localhost`, separated by `;`. `localhost` is needed by the IIS warm-up and the install script's final check. Requests with another `Host` header are refused; the app does not start while a `FILL-IN` placeholder is left.
- `PrScan:Ado:HookRequestsPerMinute` (default 60): the hook is rate limited per remote address, and Azure DevOps Server posts every project's hooks from one address. Raise it if many PRs are pushed at once; a refused hint is not lost, because polling picks the PR up.
- `DataDirectory`: the same folder as `-DataDir`.
- `Ado`: collection URL, the bot's token (`Pat`), and the user name and password for the service hook.
- `DefaultProvider` and `Providers`: Foundry or an OpenAI-compatible endpoint such as the internal Strata server.
- `Entra`: tenant id, client id and secret from step 2. No default values exist; missing or malformed values stop startup
  with a message that names the setting (never its value).

Then recycle the pool: `Restart-WebAppPool PrScan`. Do not commit this file; keep it out of backups that other people can read.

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

## 4. Bot account (Azure DevOps)

Create a service account that can read the repositories you scan. Create a personal access token for it with
(names may differ slightly by version, verify on your server): Code (read), Code (status), and Pull Request Threads (read and write).
Put it in `Ado:Pat`. It is only sent to the Azure DevOps host and never to an AI provider.

## 5. Service hook

In each project: Project settings, Service hooks, Create subscription, **Web Hooks**.
Create two subscriptions, trigger **Pull request created** and **Pull request updated** (all branches you want scanned).

- URL: `<PublicBaseUrl>/hooks/azure-devops`
- Basic authentication user name and password: `Ado:HookUser` and `Ado:HookPassword`
- Resource details to send: All. Only the repository id and PR id are used; everything else is re-read from Azure DevOps.

Test it from the subscription page. If Azure DevOps refuses to call an internal address, leave the hook out: with
`Ado:PollSeconds` above 0 the app polls every enabled repository instead.

## 6. First sign-in and first repository

1. Open `<PublicBaseUrl>/`, sign in with an account that has the **Admin** role.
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
| 500.30 at startup, log names a `PrScan:...` setting | A required setting is missing or still `FILL-IN` | Fix `appsettings.Production.json`, recycle the pool |
| Sign-in loops back to the error page | Redirect URI does not match, wrong secret, wrong tenant | Compare `<PublicBaseUrl>/signin-oidc` with the registration; check the audit log for `signin-failed` |
| "No access" after sign-in | No app role assigned, or the role value is misspelled | Assign a role in the enterprise application; values are `Admin`, `Reviewer`, `Viewer`; sign in again |
| Scans stay queued | Worker not running (pool idle or stopped), or another process holds the worker lock | Pool start mode AlwaysRunning, Health page, restart the pool |
| Health says Azure DevOps or a provider fails | Certificate not trusted, firewall, wrong token | Step 7, check the token expiry |
| Cookies lost after every restart | Data protection keys not persisted | The data folder must be writable by the pool identity |
| Permission errors in the log | ACLs too tight after changing the identity | Rerun the script; it resets the permissions |
