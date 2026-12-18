// Set at build time by esbuild (--define); true only in the local test harness build.
declare const __HARNESS__: boolean;
interface Window {
  /** Set by dist/config.js (written by scripts/package.mjs). */
  PRSCAN_URL?: string;
}
