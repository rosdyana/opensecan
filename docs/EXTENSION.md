# PrScan extension for Azure DevOps Server

The extension adds an **AI Scan** tab to pull requests and a **PrScan** page under Repos. It shows the latest scan result,
open findings and a link to the PrScan report. It reads from PrScan with the signed-in person's Azure DevOps token; it holds
no secret. Design: "Azure DevOps extension (Milestone 3)" in DESIGN.md.

> **Status: written but not tested on a real Azure DevOps Server.** It builds, type-checks and renders in a browser against a
> fake PrScan (`extension/test`). Which host values the pull request tab receives, the exact Upload menu text and the
> Server 2022/2025 version numbers were not confirmed from Microsoft's documentation (see "Not verified" below).

## 1. Build the .vsix

Needs Node 22 or newer (LTS) and npm, on any machine (it does not need to be the PrScan server).

```bash
cd extension
npm ci
PRSCAN_URL=https://prscan.example npm run package
```

- `PRSCAN_URL` is the public address of PrScan as browsers see it: `https://`, no trailing slash, for example
  `https://prscan.corp.example/prscan`. It is written into the package (and into its content security policy), nothing else is.
- The result is `out/prscan-internal.prscan-<version>.vsix` (the `out` folder is next to `extension`).
- Every run raises the patch version in `extension/vss-extension.json` (`0.1.1`, `0.1.2`, ...) because the server refuses
  the same version twice. Commit that file after building.
- The publisher id is `prscan-internal`. To use another: `PRSCAN_PUBLISHER=corp-tools npm run package`.

## 2. Upload and install on Azure DevOps Server

Azure DevOps Server has its own extension gallery for private extensions. Microsoft's pages confirm the local gallery
management portal (`https://<server>/<virtual directory>/_gallery/manage`) and that uploading needs membership of **Team
Foundation Administrators** with **Edit instance-level information**.

1. Sign in with such an account and open the gallery management portal (the address above).
2. Upload the `.vsix` there (for a new version, upload the new file for the same extension; the version must be higher).
3. Open the project collection: **Collection settings > Extensions**. The extension appears under **Shared**
   (or browse the local gallery); choose **Install** and confirm the permission it asks for (read source code, `vso.code`).
   Installing needs the **Project Collection Administrators** group.

Exact button names differ a little between Server 2022 and 2025 and were not checked on a running server.
The extension also targets Azure DevOps Services in its manifest, but PrScan is meant for Server.

## 3. Where it appears

- Pull request: a tab named **AI Scan** next to Overview, Files, Updates and Commits.
- Repos: a page named **PrScan** in the Repos menu (Files, Commits, Pushes, Branches, ...).

## 4. What PrScan must allow

The browser calls PrScan directly from the Azure DevOps page, so PrScan has to allow that origin (CORS):

```json
"PrScan": { "Extension": { "AllowedOrigins": [ "https://ado.example" ] } }
```

The value is the origin of Azure DevOps Server (scheme, host, port; no path): `https://ado.example`, not
`https://ado.example/tfs`. The default is the origin of the configured collection URL, which is right if the collection is
served from the same host the browsers use. Restart the app pool after changing it.

## 5. Certificate trust

Browsers must trust PrScan's certificate, or the call fails with no useful message. With an internal CA, the CA is normally
already in the Windows trust store (domain-joined machines). Test by opening `https://prscan.example/healthz` in the same
browser; it must open without a warning. Browsers do not offer a click-through for a blocked background request.

## 6. Updating

Run `npm run package` again (new version), upload the new `.vsix` in the gallery management portal. Collections that have the
extension installed update to it; reload the Azure DevOps page. Changing `PRSCAN_URL` needs a new build.

## 7. Troubleshooting

| Symptom | Check |
|---|---|
| Tab or page stays blank | Open the browser console (F12), reload. A line starting `PrScan tab` or `PrScan hub` names the problem. A message about "Content Security Policy" means `connect-src` does not match `PRSCAN_URL` (rebuild with the right address). |
| "PrScan could not verify your Azure DevOps sign-in" (HTTP 401) | PrScan could not use the token against `CollectionUrl`. Check PrScan's `CollectionUrl` equals the collection the extension is installed in, and that the PrScan server can reach it. |
| "PrScan at ... cannot be reached" | VPN or network; the browser does not trust PrScan's certificate (section 5); or `PrScan:Extension:AllowedOrigins` does not list the Azure DevOps origin (the console shows a CORS error). |
| "Could not determine the repository or pull request" | The tab did not receive the pull request id from the host. The message lists the configuration keys the host passed; send them to the maintainer. |
| "This repository is not enabled in PrScan" | Enable the repository in PrScan. |
| "PrScan is not set up yet" (503) | PrScan is still in setup mode. |
| Upload says the version exists | Build again; every package raises the version. |

The **Re-scan** button queues a scan of the pull request's current commit for anyone who can read the pull request in Azure
DevOps (no PrScan role needed; the audit log names their Azure DevOps account), and the tab refreshes by itself until the
result is in. Re-scan in the PrScan report page still needs the Reviewer role. `frame-ancestors`
cannot be set from the page's meta tag; PrScan pages themselves refuse framing, which is why the extension talks to a JSON
API instead of embedding them.

## Not verified

- The values the pull request tab receives (repository id, pull request id). The code tries the contribution
  configuration, then the host page route and query, and shows the keys it saw if none works.
- Version numbers of Azure DevOps Server 2022 and 2025 (Microsoft's table stops at 2020 = 18.0). The manifest uses
  `Microsoft.VisualStudio.Services`, which Microsoft documents as Azure DevOps Services plus Server 14.2 and later.
- The Express edition: nothing found that says it differs from the full server for extensions.
- `azure-devops-extension-sdk` 5.0.0 on-premises: its only change from 4.2.0 is the Nested App Authentication bridge, which
  the extension does not use; the handshake is unchanged.
