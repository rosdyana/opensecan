import * as SDK from "azure-devops-extension-sdk";

// Host service ids are plain strings; they are written here instead of importing azure-devops-extension-api,
// which would add a second runtime package (and its peer range stops at SDK 4).
const REPOSITORY_SERVICE = "ms.vss-code-web.vc-repository-service";
const NAVIGATION_SERVICE = "ms.vss-features.host-navigation-service";

interface RepositoryService {
  getCurrentGitRepository(): Promise<{ id?: string } | null>;
}
interface NavigationService {
  getPageRoute(): Promise<{ routeValues?: Record<string, unknown> } | undefined>;
  getQueryParams?(): Promise<Record<string, string> | undefined>;
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isGuid(v: unknown): v is string {
  return typeof v === "string" && GUID.test(v);
}

/** The current repository id from the host's repository service (works on the Repos hubs and on pull request pages). */
export async function currentRepositoryId(): Promise<string | null> {
  const svc = await SDK.getService<RepositoryService>(REPOSITORY_SERVICE);
  const repo = await svc.getCurrentGitRepository();
  return repo && isGuid(repo.id) ? repo.id : null;
}

/** Positive integer from a number or numeric string, otherwise null. */
function toPositiveInt(v: unknown): number | null {
  if (typeof v === "number" && Number.isSafeInteger(v) && v > 0) return v;
  if (typeof v === "string" && /^\d{1,9}$/.test(v) && Number(v) > 0) return Number(v);
  return null;
}

/** Looks for a pullRequestId key (any case) up to three levels deep. */
function findPullRequestId(obj: unknown, depth = 0): number | null {
  if (!obj || typeof obj !== "object" || depth > 3) return null;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (k.toLowerCase() === "pullrequestid") {
      const n = toPositiveInt(v);
      if (n !== null) return n;
    }
  }
  for (const v of Object.values(obj as Record<string, unknown>)) {
    const n = findPullRequestId(v, depth + 1);
    if (n !== null) return n;
  }
  return null;
}

/**
 * The pull request id in a pull request tab. NOT verified on a real server (Microsoft's samples do not show it), so
 * it tries, in order: the contribution configuration, the host page's route values, the host page's query parameters.
 */
export async function currentPullRequestId(): Promise<number | null> {
  const fromConfig = findPullRequestId(SDK.getConfiguration());
  if (fromConfig !== null) return fromConfig;
  try {
    const nav = await SDK.getService<NavigationService>(NAVIGATION_SERVICE);
    const route = await nav.getPageRoute();
    const fromRoute = findPullRequestId(route?.routeValues ?? route);
    if (fromRoute !== null) return fromRoute;
    if (nav.getQueryParams) {
      const fromQuery = findPullRequestId(await nav.getQueryParams());
      if (fromQuery !== null) return fromQuery;
    }
  } catch {
    // service missing on this server version: fall through
  }
  return null;
}

/** Repository id for a pull request tab: service first, then configuration. */
export async function pullRequestRepositoryId(): Promise<string | null> {
  try {
    const id = await currentRepositoryId();
    if (id) return id;
  } catch {
    // fall through
  }
  const cfg = SDK.getConfiguration();
  for (const key of ["repositoryId", "repoId"]) {
    if (isGuid(cfg[key])) return cfg[key];
  }
  return null;
}

/** Names (never values) of the configuration keys, for the "could not determine" message. */
export function configurationKeys(): string {
  return Object.keys(SDK.getConfiguration()).sort().join(", ");
}
