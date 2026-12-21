import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { AlertStatusBadge, SeverityBadge, SimulatedTag, StatusBadge } from "../components/Badges";
import { MetricChart } from "../components/MetricChart";
import { SecurityFindings } from "../components/SecurityFindings";
import { Button, Card, Empty, ErrorBanner, Modal, PageHeader } from "../components/ui";
import { api, type Alert, type EventPage, type MetricSeries, type Server, type ServerSecurity, type ServerWithKey } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatBps, formatDateTime, formatDuration, formatPct, formatRelative, withGaps } from "../lib/format";
import { usePolling } from "../lib/usePolling";
import { describeUser, EVENT_LABELS } from "./Events";
import { KeyReveal } from "./Servers";

const RANGES = [
  { key: "15m", label: "15 min", seconds: 900 },
  { key: "1h", label: "1 hour", seconds: 3600 },
  { key: "6h", label: "6 hours", seconds: 21600 },
  { key: "24h", label: "24 hours", seconds: 86400 },
  { key: "7d", label: "7 days", seconds: 604800 },
] as const;

const pct = (v: number) => `${Math.round(v)}%`;

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-0.5 text-sm text-slate-800">{children}</dd>
    </div>
  );
}

export function ServerDetail() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const { isAdmin } = useAuth();
  const [range, setRange] = useState<(typeof RANGES)[number]>(RANGES[1]);
  const [issued, setIssued] = useState<ServerWithKey | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const server = usePolling(() => api<Server>(`/servers/${id}`), [id], 15000);
  const metrics = usePolling(() => api<MetricSeries>(`/servers/${id}/metrics?range=${range.key}`), [id, range.key], 15000);
  const alerts = usePolling(() => api<Alert[]>(`/alerts?status=all&server_id=${id}&limit=20`), [id], 15000);
  const security = usePolling(() => api<ServerSecurity>(`/servers/${id}/security`), [id], 30000);
  const events = usePolling(() => api<EventPage>(`/security/events?range=24h&limit=10&server_id=${id}`), [id], 30000);
  const [securityOverride, setSecurityOverride] = useState<ServerSecurity | null>(null);

  const chartData = useMemo(
    () => (metrics.data ? withGaps(metrics.data.points, metrics.data.bucket_seconds) : []),
    [metrics.data],
  );
  const s = server.data;

  async function act(action: "rotate-key" | "revoke" | "delete") {
    const prompts = {
      "rotate-key": "Issue a new key? The current key stops working immediately.",
      revoke: "Revoke this agent's key? The agent will be rejected until a new key is issued.",
      delete: "Delete this server and all of its metrics and alerts? This cannot be undone.",
    };
    if (!window.confirm(prompts[action])) return;
    setActionError(null);
    try {
      if (action === "delete") {
        await api(`/servers/${id}`, { method: "DELETE" });
        navigate("/servers");
        return;
      }
      const result = await api<ServerWithKey | Server>(`/servers/${id}/${action}`, { method: "POST" });
      if ("api_key" in result) setIssued(result);
      void server.reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Action failed");
    }
  }

  if (server.error && !s) return <ErrorBanner message={server.error} />;
  if (!s) return <Empty>Loading…</Empty>;

  return (
    <>
      <div className="mb-2 text-sm">
        <Link to="/servers" className="text-blue-700 hover:underline">← Servers</Link>
      </div>
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            {s.name} <StatusBadge status={s.status} /> {s.is_simulated && <SimulatedTag />}
          </span>
        }
        subtitle={s.description ?? undefined}
        actions={
          isAdmin && (
            <>
              <Button onClick={() => void act("rotate-key")}>{s.revoked_at ? "Issue new key" : "Rotate key"}</Button>
              {!s.revoked_at && <Button variant="danger" onClick={() => void act("revoke")}>Revoke key</Button>}
              <Button variant="danger" onClick={() => void act("delete")}>Delete</Button>
            </>
          )
        }
      />
      <ErrorBanner message={actionError} />

      <Card className="mb-6">
        <dl className="grid grid-cols-2 gap-4 md:grid-cols-4 xl:grid-cols-8">
          <Field label="CPU">{formatPct(s.latest?.cpu_pct)}</Field>
          <Field label="Memory">{formatPct(s.latest?.mem_pct)}</Field>
          <Field label="Disk (/)">{formatPct(s.latest?.disk_root_pct)}</Field>
          <Field label="Uptime">{formatDuration(s.latest?.uptime_s)}</Field>
          <Field label="Hostname">{s.hostname ?? "–"}</Field>
          <Field label="OS">{s.os_name ? `${s.os_name} ${s.os_version ?? ""}` : "–"}</Field>
          <Field label="Kernel / agent">{s.kernel ?? "–"} · {s.agent_version ?? "–"}</Field>
          <Field label="Last seen">{formatRelative(s.last_seen_at)}</Field>
        </dl>
      </Card>

      <div className="mb-4 flex flex-wrap items-center gap-2" role="group" aria-label="Time range">
        {RANGES.map((r) => (
          <button
            key={r.key}
            onClick={() => setRange(r)}
            aria-pressed={range.key === r.key}
            className={`rounded-md border px-3 py-1 text-sm ${range.key === r.key ? "border-blue-700 bg-blue-700 text-white" : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"}`}
          >
            {r.label}
          </button>
        ))}
        {metrics.data && (
          <span className="ml-2 text-xs text-slate-500">
            {metrics.data.points.length} points · {metrics.data.bucket_seconds}s buckets (average)
          </span>
        )}
      </div>
      <ErrorBanner message={metrics.error} />

      <div className="mb-6 grid gap-6 xl:grid-cols-2">
        <Card title="CPU and memory (%)">
          {chartData.length ? (
            <MetricChart data={chartData} rangeSeconds={range.seconds} yFormatter={pct} percent
              series={[{ key: "cpu_pct", name: "CPU", color: "var(--series-1)" },
                       { key: "mem_pct", name: "Memory", color: "var(--series-2)" }]}
              threshold={{ value: 90, label: "CPU alert 90%" }} />
          ) : <Empty>No samples in this range.</Empty>}
        </Card>
        <Card title="Root disk usage (%)">
          {chartData.length ? (
            <MetricChart data={chartData} rangeSeconds={range.seconds} yFormatter={pct} percent
              series={[{ key: "disk_root_pct", name: "Disk", color: "var(--series-1)" }]}
              threshold={{ value: 90, label: "Alert 90%" }} />
          ) : <Empty>No samples in this range.</Empty>}
        </Card>
        <Card title="Network throughput" className="xl:col-span-2">
          {chartData.length ? (
            <MetricChart data={chartData} rangeSeconds={range.seconds} yFormatter={formatBps}
              series={[{ key: "net_rx_bps", name: "Received", color: "var(--series-1)" },
                       { key: "net_tx_bps", name: "Sent", color: "var(--series-2)" }]} />
          ) : <Empty>No samples in this range.</Empty>}
        </Card>
      </div>

      <div id="security" className="mb-6 grid gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <SecurityFindings serverId={id} data={securityOverride ?? security.data} isAdmin={isAdmin}
            onChange={(v) => { setSecurityOverride(v); void security.reload().then(() => setSecurityOverride(null)); }} />
        </div>
        <Card title="Recent security events (24 h)"
          actions={<Link to="/events" className="text-xs text-blue-700 hover:underline">All events</Link>}>
          {!events.data?.items.length ? <Empty>No SSH or sudo events in the last 24 hours.</Empty> : (
            <ul className="divide-y divide-slate-100 text-sm">
              {events.data.items.map((e) => (
                <li key={e.id} className="py-2">
                  <div className={`font-medium ${EVENT_LABELS[e.kind].tone}`}>{EVENT_LABELS[e.kind].label}</div>
                  <div className="text-xs text-slate-600">
                    {describeUser(e)}{e.source_ip && <> · <span className="font-mono">{e.source_ip}</span></>}
                  </div>
                  <div className="text-xs text-slate-400">{formatDateTime(e.occurred_at)}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Alerts for this server">
        {!alerts.data?.length ? (
          <Empty>No alerts recorded.</Empty>
        ) : (
          <ul className="divide-y divide-slate-100">
            {alerts.data.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                <SeverityBadge severity={a.severity} />
                <span className="flex-1 text-slate-800">{a.message}</span>
                <AlertStatusBadge status={a.status} />
                <span className="text-xs text-slate-500">{formatDateTime(a.opened_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Modal open={issued !== null} title="Agent key issued" onClose={() => setIssued(null)}>
        {issued && <KeyReveal result={issued} onDone={() => setIssued(null)} />}
      </Modal>
    </>
  );
}
