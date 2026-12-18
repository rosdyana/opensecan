import { build } from "esbuild";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const entries = ["pr-tab", "repo-hub"];

/** PrScan base URL: https, no credentials/query/fragment, no trailing slash. Throws with a plain message otherwise. */
export function validatePrscanUrl(raw) {
  if (!raw) throw new Error("PRSCAN_URL is not set (or pass --url https://prscan.example).");
  if (raw.endsWith("/")) throw new Error(`PRSCAN_URL must not end with a slash: ${raw}`);
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`PRSCAN_URL is not a valid URL: ${raw}`);
  }
  if (u.protocol !== "https:") throw new Error(`PRSCAN_URL must start with https:// : ${raw}`);
  if (u.username || u.password || u.search || u.hash) throw new Error("PRSCAN_URL must not hold credentials, a query or a fragment.");
  return raw;
}

/** Meta CSP. style-src needs 'unsafe-inline' because the SDK's applyTheme injects a <style> element with the theme variables. */
export function csp(prscanUrl) {
  const origin = new URL(prscanUrl).origin;
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    `connect-src ${origin}`,
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
}

/** Bundles the two pages into dist/ and writes dist/config.js and the HTML pages for the given PrScan URL. */
export async function buildDist(prscanUrl) {
  const dist = join(root, "dist");
  rmSync(dist, { recursive: true, force: true });
  mkdirSync(dist, { recursive: true });
  await build({
    entryPoints: entries.map((e) => join(root, "src", `${e}.ts`)),
    outdir: dist,
    bundle: true,
    minify: true,
    format: "iife",
    target: "es2020",
    platform: "browser",
    define: { __HARNESS__: "false" },
    legalComments: "none",
    logLevel: "warning",
  });
  writeFileSync(join(dist, "config.js"), `window.PRSCAN_URL=${JSON.stringify(prscanUrl)};\n`);
  const policy = csp(prscanUrl);
  for (const e of entries) {
    const html = readFileSync(join(root, "html", `${e}.html`), "utf8").replace("__CSP__", policy);
    writeFileSync(join(dist, `${e}.html`), html);
  }
}

/** Bundles the pages for the local test harness: SDK replaced by test/sdk-stub.ts, no CSP, nothing written to dist/. */
export async function buildHarness() {
  const out = join(root, "dist-harness");
  rmSync(out, { recursive: true, force: true });
  await build({
    entryPoints: entries.map((e) => join(root, "src", `${e}.ts`)),
    outdir: out,
    bundle: true,
    minify: false,
    sourcemap: "inline",
    format: "iife",
    target: "es2020",
    platform: "browser",
    alias: { "azure-devops-extension-sdk": join(root, "test", "sdk-stub.ts") },
    define: { __HARNESS__: "true" },
    logLevel: "warning",
  });
}
