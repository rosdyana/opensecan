// npm run build           bundle into dist/ (PRSCAN_URL optional here; a placeholder is used when unset)
// npm run build:harness   bundle into dist-harness/ with the SDK stub (see README.md)
import { buildDist, buildHarness, validatePrscanUrl } from "./lib.mjs";

if (process.argv.includes("--harness")) {
  await buildHarness();
  console.log("Built dist-harness/. Serve the extension/ folder and open test/stub.html (see README.md).");
} else {
  const fromEnv = process.env.PRSCAN_URL;
  const url = fromEnv ? validatePrscanUrl(fromEnv) : "https://prscan.example.invalid";
  if (!fromEnv) console.warn("PRSCAN_URL not set: dist/ uses the placeholder https://prscan.example.invalid (fine for a build check, not for upload).");
  await buildDist(url);
  console.log("Built dist/.");
}
