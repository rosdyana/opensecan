// PRSCAN_URL=https://prscan.example npm run package   (or: npm run package -- --url https://prscan.example)
// Optional: PRSCAN_PUBLISHER / --publisher overrides the publisher id in vss-extension.json.
// Builds dist/, bumps the patch version in vss-extension.json (the gallery refuses the same version twice),
// then writes the .vsix to ../out/. No secret is read or written; only the public PrScan URL goes into the package.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildDist, root, validatePrscanUrl } from "./lib.mjs";

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

let url;
try {
  url = validatePrscanUrl(arg("url") ?? process.env.PRSCAN_URL);
} catch (e) {
  console.error(`Error: ${e.message}`);
  process.exit(1);
}
const publisher = arg("publisher") ?? process.env.PRSCAN_PUBLISHER;
if (publisher && !/^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(publisher)) {
  console.error("Error: publisher may contain only letters, digits and hyphens.");
  process.exit(1);
}

await buildDist(url);

const manifestPath = join(root, "vss-extension.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(manifest.version);
if (!m) {
  console.error(`Error: version in vss-extension.json must be major.minor.patch, found ${manifest.version}`);
  process.exit(1);
}
manifest.version = `${m[1]}.${m[2]}.${Number(m[3]) + 1}`;
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
console.log(`Version ${m[0]} -> ${manifest.version} (commit vss-extension.json so the next build continues from here)`);

const tfx = join(root, "node_modules", "tfx-cli", "_build", "tfx-cli.js");
const args = [tfx, "extension", "create", "--manifest-globs", "vss-extension.json", "--output-path", "../out/", "--no-prompt"];
if (publisher) args.push("--publisher", publisher);
execFileSync(process.execPath, args, { cwd: root, stdio: "inherit" });
console.log(`PrScan URL in this package: ${url}`);
