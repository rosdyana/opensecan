import { HttpError, NetworkError } from "./api";

/** PrScan base URL from dist/config.js: https, no trailing slash. Empty when missing or malformed. */
export function prscanUrl(): string {
  const raw = window.PRSCAN_URL;
  if (typeof raw !== "string") return "";
  if (raw.endsWith("/")) return "";
  try {
    const u = new URL(raw);
    // The local test harness may use http://localhost; the production bundle never does.
    const okScheme = u.protocol === "https:" || (__HARNESS__ && u.protocol === "http:");
    return okScheme && !u.username && !u.password ? raw : "";
  } catch {
    return "";
  }
}

/**
 * Returns the URL only when it is absolute, uses the same scheme as the configured PrScan URL, and lives under it
 * (PRSCAN_URL + "/"). Anything else (javascript:, other hosts, relative) becomes null and is shown as plain text.
 */
export function safeReportUrl(base: string, url: string | null | undefined): string | null {
  if (!base || typeof url !== "string") return null;
  if (!url.startsWith(base + "/")) return null;
  if (!__HARNESS__ && !url.startsWith("https://")) return null;
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" && !(__HARNESS__ && u.protocol === "http:")) return null;
    return u.href.startsWith(base + "/") ? u.href : null;
  } catch {
    return null;
  }
}

type Child = Node | string | null | undefined | false;

/** createElement helper. Text goes through text nodes only; attributes are static strings from this code. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

export function clear(node: Element): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

/** An anchor to a PrScan report, or null when the URL fails the rule (callers then show plain text only). */
export function reportLink(base: string, url: string | null | undefined, label: string, cls = "link"): HTMLElement | null {
  const safe = safeReportUrl(base, url);
  if (!safe) return null;
  return h("a", { class: cls, href: safe, target: "_blank", rel: "noopener noreferrer" }, label);
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "-" : d.toLocaleString();
}

export type Badge = { text: string; cls: "passed" | "failed" | "running" | "none" | "error" };

export function badgeFor(status: string | null | undefined, result: string | null | undefined): Badge {
  const s = (status ?? "").toLowerCase();
  const r = (result ?? "").toLowerCase();
  if (s === "queued") return { text: "Queued", cls: "running" };
  if (s === "running") return { text: "Running", cls: "running" };
  if (s === "error") return { text: "Scan error", cls: "error" };
  if (s === "superseded" || s === "outdated") return { text: "Out of date", cls: "none" };
  if (r === "passed" || r === "succeeded" || (r === "" && s === "succeeded")) return { text: "Passed", cls: "passed" };
  if (r === "failed" || s === "failed") return { text: "Failed", cls: "failed" };
  return { text: "Not scanned", cls: "none" };
}

export function badgeEl(b: Badge): HTMLElement {
  // The text is repeated in words, never colour alone.
  return h("span", { class: `badge badge-${b.cls}` }, b.text);
}

export function isRunning(status: string | null | undefined): boolean {
  const s = (status ?? "").toLowerCase();
  return s === "queued" || s === "running";
}

/** A box for a state message (error, empty, info). */
export function notice(kind: "info" | "error", title: string, detail?: string, extra?: Node): HTMLElement {
  return h(
    "div",
    { class: `notice notice-${kind}`, role: kind === "error" ? "alert" : "status" },
    h("strong", null, title),
    detail ? h("p", null, detail) : null,
    extra ?? null,
  );
}

export function describeError(err: unknown, base: string): { title: string; detail: string } {
  if (err instanceof HttpError) {
    if (err.status === 401) return { title: "PrScan could not verify your Azure DevOps sign-in", detail: "Reload the page. If it keeps happening, ask the PrScan administrator to check the Azure DevOps address PrScan is set up with." };
    if (err.status === 403 || err.status === 404) return { title: "PrScan will not show this", detail: `PrScan answered HTTP ${err.status}: Azure DevOps did not let you read this repository or pull request, or it is not known to PrScan.` };
    if (err.status === 429) return { title: "Too many requests", detail: "PrScan asks you to wait a moment. Press Refresh in a minute." };
    if (err.status === 503) return { title: "PrScan is not set up yet", detail: "PrScan is in setup mode. Ask the PrScan administrator to finish the setup wizard." };
    return { title: "PrScan returned an error", detail: `PrScan answered HTTP ${err.status}.` };
  }
  if (err instanceof NetworkError) {
    return { title: `PrScan at ${base || "(address not set)"} cannot be reached`, detail: "Check VPN and that the browser trusts its certificate. If both are fine, PrScan:Extension:AllowedOrigins must list this Azure DevOps address." };
  }
  return { title: "Something went wrong", detail: "Open the browser console (F12) for details." };
}
