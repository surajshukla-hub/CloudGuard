// Thin fetch wrapper. Session = httpOnly cookie (never visible to JS);
// the CSRF token is held in memory and sent on every state-changing request.

export type Role = "admin" | "viewer";
export type ServerStatus = "online" | "offline" | "pending" | "revoked";

export interface User {
  id: number;
  username: string;
  role: Role;
}

export interface LatestMetrics {
  collected_at: string;
  cpu_pct: number;
  mem_pct: number;
  disk_root_pct: number;
  net_rx_bps: number | null;
  net_tx_bps: number | null;
  uptime_s: number | null;
}

export interface Server {
  id: string;
  name: string;
  description: string | null;
  is_simulated: boolean;
  status: ServerStatus;
  api_key_prefix: string;
  api_key_created_at: string;
  revoked_at: string | null;
  hostname: string | null;
  os_name: string | null;
  os_version: string | null;
  kernel: string | null;
  agent_version: string | null;
  last_seen_at: string | null;
  created_at: string;
  active_alerts: number;
  latest: LatestMetrics | null;
}

export interface ServerWithKey {
  server: Server;
  api_key: string;
}

export interface MetricPoint {
  t: string;
  cpu_pct: number;
  mem_pct: number;
  disk_root_pct: number;
  net_rx_bps: number | null;
  net_tx_bps: number | null;
  samples: number;
}

export interface MetricSeries {
  server_id: string;
  range: string;
  bucket_seconds: number;
  start: string;
  end: string;
  points: MetricPoint[];
}

export type AlertStatus = "open" | "acknowledged" | "resolved";

export interface Alert {
  id: number;
  rule_key: string;
  subject: string | null;
  server_id: string;
  server_name: string;
  server_is_simulated: boolean;
  status: AlertStatus;
  severity: "warning" | "critical";
  title: string;
  message: string;
  trigger_value: number | null;
  opened_at: string;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  resolution: string | null;
}

export interface AlertRule {
  key: string;
  name: string;
  kind: string;
  metric: string | null;
  threshold: number | null;
  clear_threshold: number | null;
  duration_seconds: number;
  quiet_seconds: number | null;
  severity: string;
  enabled: boolean;
}

export interface Overview {
  servers_total: number;
  servers_by_status: Record<ServerStatus, number>;
  simulated_servers: number;
  active_alerts: number;
  active_alerts_by_severity: Record<string, number>;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;
export function setCsrfToken(token: string | null) {
  csrfToken = token;
}

export const UNAUTHORIZED_EVENT = "cloudguard:unauthorized";

function detailMessage(body: unknown, fallback: string): string {
  if (body && typeof body === "object" && "detail" in body) {
    const d = (body as { detail: unknown }).detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d) && d.length && typeof d[0]?.msg === "string") return d[0].msg;
  }
  return fallback;
}

export async function api<T>(
  path: string,
  options: { method?: string; body?: unknown } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  if (res.status === 401 && path !== "/auth/login") {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, detailMessage(body, `Request failed (${res.status})`));
  return body as T;
}

// ---- Batch 2: security --------------------------------------------------------

export type CheckStatus = "passed" | "warning" | "failed" | "unknown";

export interface CheckResult {
  check_id: string;
  title: string;
  check_version: number;
  status: CheckStatus;
  reason: string | null;
  summary: string;
  evidence: Record<string, unknown>;
  collected_at: string;
  received_at: string;
  stale: boolean;
}

export interface ServerSecurity {
  server_id: string;
  assessed_at: string | null;
  stale: boolean;
  stale_after_seconds: number;
  service_allowlist: string[] | null;
  results: CheckResult[];
}

export interface PostureRow {
  server_id: string;
  name: string;
  is_simulated: boolean;
  server_status: ServerStatus;
  assessed_at: string | null;
  stale: boolean;
  counts: Record<CheckStatus, number>;
  checks: Record<string, CheckStatus>;
}

export interface Posture {
  check_ids: string[];
  check_titles: Record<string, string>;
  totals: Record<CheckStatus, number>;
  servers_assessed: number;
  servers_stale: number;
  servers_never_assessed: number;
  rows: PostureRow[];
}

export type EventKind = "ssh_failed" | "ssh_success" | "sudo_command" | "sudo_failed" | "sudo_denied";

export interface SecurityEvent {
  id: number;
  server_id: string;
  server_name: string;
  server_is_simulated: boolean;
  kind: EventKind;
  occurred_at: string;
  source_ip: string | null;
  username: string | null;
  user_valid: boolean | null;
  auth_method: string | null;
  target_user: string | null;
}

export interface EventPage {
  total: number;
  range: string;
  items: SecurityEvent[];
}

export interface SourceSummary {
  source_ip: string;
  failures: number;
  servers: number;
  last_at: string;
}
