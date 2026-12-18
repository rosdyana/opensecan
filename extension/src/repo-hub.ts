import * as SDK from "azure-devops-extension-sdk";
import { getJson, type RepoResponse } from "./api";
import { currentRepositoryId } from "./context";
import { badgeEl, badgeFor, clear, describeError, formatTime, h, notice, prscanUrl, reportLink } from "./ui";

function refreshButton(onClick: () => void): HTMLElement {
  const b = h("button", { type: "button", class: "btn" }, "Refresh");
  b.addEventListener("click", onClick);
  return b;
}

function render(root: HTMLElement, base: string, data: RepoResponse, refresh: () => void): void {
  clear(root);
  root.append(h("h1", null, "PrScan"));
  if (!data.enabled) {
    root.append(notice("info", "This repository is not enabled in PrScan", "Ask the PrScan administrator to enable it. Nothing is scanned until then."));
    return;
  }
  if (data.scans.length === 0) {
    root.append(notice("info", "No scans yet", "Scans appear here after a pull request in this repository is scanned.", refreshButton(refresh)));
    return;
  }
  const rows = data.scans.map((s) => {
    const link = reportLink(base, s.reportUrl, "Report");
    return h(
      "tr",
      null,
      h("td", null, `#${s.pullRequestId}`),
      h("td", null, s.title),
      h("td", null, badgeEl(badgeFor(s.status, s.result))),
      h("td", null, formatTime(s.finishedAt)),
      h("td", null, link ?? h("span", { class: "muted" }, "-")),
    );
  });
  root.append(
    h(
      "table",
      { class: "grid" },
      h("caption", null, "Recent scans"),
      h(
        "thead",
        null,
        h("tr", null, h("th", { scope: "col" }, "Pull request"), h("th", { scope: "col" }, "Title"), h("th", { scope: "col" }, "Status"), h("th", { scope: "col" }, "Finished"), h("th", { scope: "col" }, "Report")),
      ),
      h("tbody", null, ...rows),
    ),
    h("div", { class: "actions" }, refreshButton(refresh)),
  );
}

async function show(root: HTMLElement): Promise<void> {
  const base = prscanUrl();
  const refresh = (): void => void show(root).catch((e) => console.error("PrScan hub", e));
  clear(root);
  root.append(h("p", { class: "muted", role: "status" }, "Loading..."));
  if (!base) {
    clear(root);
    root.append(notice("error", "The PrScan address is missing from this extension build", "Rebuild the extension with PRSCAN_URL set (see docs/EXTENSION.md)."));
    return;
  }
  try {
    const repositoryId = await currentRepositoryId();
    if (!repositoryId) {
      clear(root);
      root.append(h("h1", null, "PrScan"), notice("info", "Pick a repository", "Open this page from a Git repository in Repos."));
      return;
    }
    const token = await SDK.getAccessToken();
    const data = await getJson<RepoResponse>(base, "/api/ext/repo", { repositoryId }, token);
    render(root, base, data, refresh);
  } catch (err) {
    console.error("PrScan hub", err);
    const d = describeError(err, base);
    clear(root);
    root.append(h("h1", null, "PrScan"), notice("error", d.title, d.detail, refreshButton(refresh)));
  }
}

async function main(): Promise<void> {
  const root = document.getElementById("root");
  try {
    await SDK.init({ loaded: false, applyTheme: true });
    await SDK.ready();
    if (!root) throw new Error("missing #root");
    await show(root);
    await SDK.notifyLoadSucceeded();
  } catch (err) {
    console.error("PrScan hub failed to start", err);
    await SDK.notifyLoadFailed(err instanceof Error ? err : String(err));
  }
}

void main();
