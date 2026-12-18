// Replaces "azure-devops-extension-sdk" in the harness build only (see scripts/build.mjs --harness).
// Values come from the harness page's query string: ?repo=<guid>&pr=<n>&token=<bearer token>
const q = new URLSearchParams(window.location.search);
const repo = q.get("repo") ?? "00000000-0000-0000-0000-000000000000";
const pr = q.get("pr") ?? "1";

export async function init(_options?: { loaded?: boolean; applyTheme?: boolean }): Promise<void> {}
export async function ready(): Promise<void> {}
export async function notifyLoadSucceeded(): Promise<void> {
  console.info("[sdk-stub] notifyLoadSucceeded");
}
export async function notifyLoadFailed(e: Error | string): Promise<void> {
  console.error("[sdk-stub] notifyLoadFailed", e);
}
export function getConfiguration(): { [key: string]: any } {
  return { repositoryId: repo, pullRequestId: Number(pr) };
}
export async function getAccessToken(): Promise<string> {
  return q.get("token") ?? "";
}
export async function getService<T>(contributionId: string): Promise<T> {
  if (contributionId === "ms.vss-code-web.vc-repository-service") {
    return { getCurrentGitRepository: async () => ({ id: repo }) } as unknown as T;
  }
  if (contributionId === "ms.vss-features.host-navigation-service") {
    return { getPageRoute: async () => ({ routeValues: { pullRequestId: pr } }) } as unknown as T;
  }
  throw new Error(`sdk-stub: no service ${contributionId}`);
}
