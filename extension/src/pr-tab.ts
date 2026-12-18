import * as SDK from "azure-devops-extension-sdk";
import { getJson, type Finding, type PrResponse, type Severity } from "./api";
import { configurationKeys, currentPullRequestId, pullRequestRepositoryId } from "./context";
import { badgeEl, badgeFor, clear, describeError, formatTime, h, isRunning, notice, prscanUrl, reportLink } from "./ui";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function refreshButton(onClick: () => void): HTMLElement {
  const b = h("button", { type: "button", class: "btn" }, "Refresh");
  b.addEventListener("click", onClick);
  return b;
}

function findingRow(f: Finding): HTMLElement {
  const where = f.file ? (f.line ? `${f.file}:${f.line}` : f.file) : "-";
  const details =
    f.explanation || f.suggestion
      ? h(
          "details",
          null,
          h("summary", null, f.title),
          f.explanation ? h("p", null, h("strong", null, "Why: "), f.explanation) : null,
          f.suggestion ? h("p", null, h("strong", null, "Suggestion: "), f.suggestion) : null,
        )
      : h("span", null, f.title);
  const sev = (f.severity ?? "").toLowerCase();
  return h(
    "tr",
    null,
    h("td", null, h("span", { class: `sev sev-${SEVERITIES.includes(sev as Severity) ? sev : "low"}` }, f.severity)),
    h("td", { class: "mono" }, where),
    h("td", null, details),
  );
}

function findingsTable(findings: Finding[]): HTMLElement {
  return h(
    "table",
    { class: "grid" },
    h("caption", null, "Open findings"),
    h("thead", null, h("tr", null, h("th", { scope: "col" }, "Severity"), h("th", { scope: "col" }, "Location"), h("th", { scope: "col" }, "Finding"))),
    h("tbody", null, ...findings.map(findingRow)),
  );
}

function render(root: HTMLElement, base: string, data: PrResponse, refresh: () => void): void {
  clear(root);
  if (!data.enabled) {
    root.append(notice("info", "This repository is not enabled in PrScan", "Ask the PrScan administrator to enable it. Nothing is scanned until then."));
    return;
  }
  const scan = data.scan;
  if (!scan) {
    root.append(notice("info", "No scan yet", "PrScan has not scanned this pull request. A scan starts when the pull request is created or updated.", refreshButton(refresh)));
    return;
  }
  const badge = badgeFor(scan.status, scan.result);
  const actions = h("div", { class: "actions" });
  const open = reportLink(base, scan.reportUrl, "Open full report", "btn btn-primary");
  // The report page has the re-scan button, checked against the Reviewer role there.
  const rescan = reportLink(base, scan.reportUrl, "Re-scan (opens report)", "btn");
  if (open) actions.append(open);
  if (rescan) actions.append(rescan);
  actions.append(refreshButton(refresh));

  root.append(
    h(
      "div",
      { class: "summary" },
      h("span", { class: "label" }, "Result"),
      badgeEl(badge),
      h("span", { class: "label" }, "Commit"),
      h("span", { class: "mono" }, (scan.commit ?? "-").slice(0, 8)),
      h("span", { class: "label" }, "Finished"),
      h("span", null, isRunning(scan.status) ? "not yet" : formatTime(scan.finishedAt)),
    ),
  );
  if (isRunning(scan.status)) {
    root.append(notice("info", "The scan is queued or running", "Press Refresh in a moment to see the result.", undefined));
  }

  const counts = h("ul", { class: "counts", "aria-label": "Open findings by severity" });
  for (const s of SEVERITIES) {
    counts.append(h("li", null, h("span", { class: `sev sev-${s}` }, s), ` ${data.bySeverity?.[s] ?? 0}`));
  }
  root.append(h("p", null, `${data.openCount} open finding${data.openCount === 1 ? "" : "s"}`), counts);

  if (data.findings.length > 0) {
    root.append(findingsTable(data.findings));
    if (data.openCount > data.findings.length) {
      root.append(h("p", { class: "muted" }, `Showing the first ${data.findings.length}. The full report lists all of them.`));
    }
  } else if (!isRunning(scan.status)) {
    root.append(h("p", { class: "muted" }, "No open findings."));
  }
  if (data.reportOnlyCount > 0) {
    root.append(h("p", { class: "muted" }, `${data.reportOnlyCount} more item${data.reportOnlyCount === 1 ? "" : "s"} appear only in the full report.`));
  }
  root.append(actions);
}

async function show(root: HTMLElement): Promise<void> {
  const base = prscanUrl();
  const refresh = (): void => void show(root).catch((e) => console.error("PrScan tab", e));
  clear(root);
  root.append(h("p", { class: "muted", role: "status" }, "Loading..."));
  if (!base) {
    clear(root);
    root.append(notice("error", "The PrScan address is missing from this extension build", "Rebuild the extension with PRSCAN_URL set (see docs/EXTENSION.md)."));
    return;
  }
  try {
    const [repositoryId, pullRequestId] = await Promise.all([pullRequestRepositoryId(), currentPullRequestId()]);
    if (!repositoryId || pullRequestId === null) {
      clear(root);
      root.append(
        notice(
          "error",
          "Could not determine the repository or pull request",
          `Azure DevOps did not tell this tab which pull request it shows. Configuration keys seen: ${configurationKeys() || "none"}. Please report this to the PrScan administrator.`,
        ),
      );
      return;
    }
    const token = await SDK.getAccessToken();
    const data = await getJson<PrResponse>(base, "/api/ext/pr", { repositoryId, pullRequestId: String(pullRequestId) }, token);
    render(root, base, data, refresh);
  } catch (err) {
    console.error("PrScan tab", err);
    const d = describeError(err, base);
    clear(root);
    root.append(notice("error", d.title, d.detail, refreshButton(refresh)));
  }
}

async function main(): Promise<void> {
  const root = document.getElementById("root");
  try {
    await SDK.init({ loaded: false, applyTheme: true });
    await SDK.ready();
    if (!root) throw new Error("missing #root");
    await show(root);
    // Handled states (errors, empty) are shown in the tab itself, so the load still counts as succeeded.
    await SDK.notifyLoadSucceeded();
  } catch (err) {
    console.error("PrScan tab failed to start", err);
    await SDK.notifyLoadFailed(err instanceof Error ? err : String(err));
  }
}

void main();
