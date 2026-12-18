export type Severity = "critical" | "high" | "medium" | "low";

export interface ScanInfo {
  id: number;
  status: string;
  result: string | null;
  commit: string | null;
  finishedAt: string | null;
  reportUrl: string | null;
}

export interface Finding {
  id: number;
  severity: string;
  category: string;
  source: string;
  file: string | null;
  line: number | null;
  title: string;
  explanation: string | null;
  suggestion: string | null;
}

export interface PrResponse {
  enabled: boolean;
  scan: ScanInfo | null;
  openCount: number;
  bySeverity: Partial<Record<Severity, number>>;
  findings: Finding[];
  reportOnlyCount: number;
}

export interface RepoScan {
  id: number;
  pullRequestId: number;
  title: string;
  status: string;
  result: string | null;
  finishedAt: string | null;
  reportUrl: string | null;
}

export interface RepoResponse {
  enabled: boolean;
  scans: RepoScan[];
}

/** An HTTP answer that was not 2xx. */
export class HttpError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
    this.name = "HttpError";
  }
}

/** The request never got an answer (network, DNS, certificate, CORS). */
export class NetworkError extends Error {
  constructor() {
    super("network");
    this.name = "NetworkError";
  }
}

export async function getJson<T>(baseUrl: string, path: string, params: Record<string, string>, token: string): Promise<T> {
  const query = new URLSearchParams(params).toString();
  let response: Response;
  try {
    response = await fetch(`${baseUrl}${path}?${query}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new NetworkError();
  }
  if (!response.ok) throw new HttpError(response.status);
  try {
    return (await response.json()) as T;
  } catch {
    throw new HttpError(response.status || 502);
  }
}

export interface RescanResponse {
  queued: boolean;
  scanId: number;
  status: string;
  reportUrl: string | null;
}

/** POST with the same rules as getJson: bearer only, no cookies, no body. */
export async function postJson<T>(baseUrl: string, path: string, params: Record<string, string>, token: string): Promise<T> {
  const query = new URLSearchParams(params).toString();
  let response: Response;
  try {
    response = await fetch(`${baseUrl}${path}?${query}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new NetworkError();
  }
  if (!response.ok) throw new HttpError(response.status);
  try {
    return (await response.json()) as T;
  } catch {
    throw new HttpError(response.status || 502);
  }
}
