# PrScan Azure DevOps extension

Plain TypeScript, bundled with esbuild. The only runtime dependency is `azure-devops-extension-sdk` (pinned). Build, upload
and install: see [docs/EXTENSION.md](../docs/EXTENSION.md). Design: "Azure DevOps extension" in docs/DESIGN.md.

```
npm ci
npm run typecheck
npm run build                                   # dist/ (placeholder PrScan URL unless PRSCAN_URL is set)
PRSCAN_URL=https://prscan.example npm run package   # bumps the version, writes ../out/*.vsix
```

## Try the tab in a normal browser (no Azure DevOps needed)

`npm run build:harness` bundles both pages into `dist-harness/` with the SDK replaced by `test/sdk-stub.ts`. The stub gives
a fixed repository id and pull request id and a token, all from the page's query string.

1. Run a local PrScan whose `PrScan:Extension:AllowedOrigins` lists `http://127.0.0.1:8099` and whose `CollectionUrl`
   is an Azure DevOps Server that accepts the token you pass below.
2. From this folder: `npm run build:harness && python3 -m http.server 8099 --bind 127.0.0.1`
3. Open
   `http://127.0.0.1:8099/test/stub.html?view=pr&url=http://localhost:5000&repo=<repository guid>&pr=<pull request id>&token=<Azure DevOps token>`
   (`view=hub` shows the Repos page; `url` is the PrScan address). The harness build accepts an `http://` PrScan URL;
   the real build never does.

The harness page has no CSP, so it does not prove the CSP. Check that on a real install (browser console shows violations).
