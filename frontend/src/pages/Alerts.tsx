import { useState } from "react";
import { Link } from "react-router-dom";
import { AlertStatusBadge, SeverityBadge, SimulatedTag } from "../components/Badges";
import { Button, Card, Empty, ErrorBanner, PageHeader } from "../components/ui";
import { api, type Alert, type AlertRule } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime } from "../lib/format";
import { usePolling } from "../lib/usePolling";

const TABS = [
  { key: "active", label: "Active" },
  { key: "resolved", label: "Resolved" },
  { key: "all", label: "All" },
] as const;

function describeRule(r: AlertRule): string {
  if (r.kind === "heartbeat") return `No data for more than ${r.duration_seconds}s`;
  if (r.kind === "events")
    return `≥ ${r.threshold} failures per source IP in ${r.duration_seconds / 60} min; clears after ${(r.quiet_seconds ?? 0) / 60} quiet min while online`;
  if (r.kind === "check") return "Fresh result 'failed'; clears on passed/warning (unknown or stale results never change it)";
  const base = `> ${r.threshold}%`;
  const dur = r.duration_seconds ? ` for ${r.duration_seconds}s` : " (latest sample)";
  return `${base}${dur}; clears below ${r.clear_threshold}%`;
}

export function Alerts() {
  const { isAdmin } = useAuth();
  const [tab, setTab] = useState<(typeof TABS)[number]["key"]>("active");
  const [actionError, setActionError] = useState<string | null>(null);
  const alerts = usePolling(() => api<Alert[]>(`/alerts?status=${tab}`), [tab], 10000);
  const rules = usePolling(() => api<AlertRule[]>("/alert-rules"), [], 60000);

  async function act(id: number, action: "acknowledge" | "resolve") {
    setActionError(null);
    try {
      await api(`/alerts/${id}/${action}`, { method: "POST" });
      void alerts.reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Action failed");
    }
  }

  return (
    <>
      <PageHeader title="Alerts" subtitle="Deduplicated: one active alert per rule, server and subject (check or source IP)." />
      <ErrorBanner message={alerts.error ?? actionError} />

      <div className="mb-4 flex gap-2" role="tablist">
        {TABS.map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key)}
            className={`rounded-md px-3 py-1 text-sm ${tab === t.key ? "bg-slate-900 text-white" : "bg-white text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50"}`}>
            {t.label}
          </button>
        ))}
      </div>

      <Card className="mb-6">
        {!alerts.data?.length ? (
          <Empty>{alerts.data ? "No alerts in this view." : "Loading…"}</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="pb-2 font-medium">Severity</th>
                  <th className="pb-2 font-medium">Alert</th>
                  <th className="pb-2 font-medium">Server</th>
                  <th className="pb-2 font-medium">Status</th>
                  <th className="pb-2 font-medium">Opened</th>
                  <th className="pb-2 font-medium">Handled</th>
                  {isAdmin && <th className="pb-2" />}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {alerts.data.map((a) => (
                  <tr key={a.id} className="align-top">
                    <td className="py-2 pr-3"><SeverityBadge severity={a.severity} /></td>
                    <td className="py-2 pr-3">
                      <div className="font-medium text-slate-800">{a.title}</div>
                      <div className="text-xs text-slate-500">{a.message}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <Link to={`/servers/${a.server_id}`} className="whitespace-nowrap text-blue-700 hover:underline">{a.server_name}</Link>
                      {a.server_is_simulated && <div className="mt-1"><SimulatedTag /></div>}
                    </td>
                    <td className="py-2 pr-3"><AlertStatusBadge status={a.status} /></td>
                    <td className="py-2 pr-3 text-xs text-slate-600">{formatDateTime(a.opened_at)}</td>
                    <td className="py-2 pr-3 text-xs text-slate-600">
                      {a.acknowledged_at && <div>Ack: {a.acknowledged_by ?? "?"}, {formatDateTime(a.acknowledged_at)}</div>}
                      {a.resolved_at && (
                        <div>Resolved{a.resolution === "auto" ? " automatically" : ` by ${a.resolved_by ?? "?"}`}, {formatDateTime(a.resolved_at)}</div>
                      )}
                    </td>
                    {isAdmin && (
                      <td className="whitespace-nowrap py-2 text-right">
                        {a.status === "open" && <Button className="mr-2" onClick={() => void act(a.id, "acknowledge")}>Acknowledge</Button>}
                        {a.status !== "resolved" && <Button onClick={() => void act(a.id, "resolve")}>Resolve</Button>}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Alert rules">
        <ul className="divide-y divide-slate-100 text-sm">
          {rules.data?.map((r) => (
            <li key={r.key} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <span className="font-medium text-slate-800">{r.name}</span>
              <span className="text-xs text-slate-500">{describeRule(r)}</span>
              <SeverityBadge severity={r.severity} />
            </li>
          ))}
        </ul>
        <p className="mt-3 text-xs text-slate-500">
          Sustained rules need fresh, gap-free samples covering the whole window; late or replayed history never opens a current alert.
          A manually resolved alert re-opens if its condition is still true.
        </p>
      </Card>
    </>
  );
}
