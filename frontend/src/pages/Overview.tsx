import { Link } from "react-router-dom";
import { SeverityBadge, SimulatedTag, StatusBadge } from "../components/Badges";
import { Card, Empty, ErrorBanner, PageHeader, UsageBar } from "../components/ui";
import { api, type Alert, type Overview as OverviewData, type Posture, type Server } from "../lib/api";
import { formatRelative } from "../lib/format";
import { usePolling } from "../lib/usePolling";

function Stat({ label, value, note }: { label: string; value: number | string; note?: string }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-1 text-3xl font-semibold tabular-nums text-slate-900">{value}</div>
      {note && <div className="mt-1 text-xs text-slate-500">{note}</div>}
    </div>
  );
}

export function Overview() {
  const { data, error } = usePolling(
    () =>
      Promise.all([
        api<OverviewData>("/overview"),
        api<Server[]>("/servers"),
        api<Alert[]>("/alerts?status=active&limit=8"),
        api<Posture>("/security/posture"),
      ]),
    [],
    10000,
  );
  const [ov, servers, alerts, posture] = data ?? [null, [], [], null];

  return (
    <>
      <PageHeader title="Overview" subtitle="Fleet health at a glance. Refreshes every 10 seconds." />
      <ErrorBanner message={error} />
      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Stat label="Servers online" value={ov ? `${ov.servers_by_status.online} / ${ov.servers_total}` : "–"}
          note={ov?.simulated_servers ? `${ov.simulated_servers} simulated` : undefined} />
        <Stat label="Offline" value={ov?.servers_by_status.offline ?? "–"} />
        <Stat label="Awaiting first report" value={ov?.servers_by_status.pending ?? "–"} />
        <Stat label="Active alerts" value={ov?.active_alerts ?? "–"}
          note={ov?.active_alerts ? `${ov.active_alerts_by_severity.critical ?? 0} critical · ${ov.active_alerts_by_severity.warning ?? 0} warning` : undefined} />
        <Link to="/security" className="block hover:ring-2 hover:ring-blue-200 rounded-lg">
          <Stat label="Failed security checks" value={posture?.totals.failed ?? "–"}
            note={posture ? `${posture.totals.warning} warning · ${posture.totals.unknown} unknown` : undefined} />
        </Link>
      </div>

      <div className="grid gap-6 xl:grid-cols-3">
        <Card title="Servers" className="xl:col-span-2">
          {servers.length === 0 ? (
            <Empty>
              No servers yet. <Link className="text-blue-700 underline" to="/servers">Register one</Link>.
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="pb-2 font-medium">Server</th>
                    <th className="pb-2 font-medium">Status</th>
                    <th className="pb-2 font-medium">CPU</th>
                    <th className="pb-2 font-medium">Memory</th>
                    <th className="pb-2 font-medium">Disk</th>
                    <th className="pb-2 font-medium">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {servers.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2 pr-3">
                        <Link to={`/servers/${s.id}`} className="whitespace-nowrap font-medium text-blue-700 hover:underline">{s.name}</Link>
                        {s.is_simulated && <div className="mt-0.5"><SimulatedTag /></div>}
                      </td>
                      <td className="py-2 pr-3"><StatusBadge status={s.status} /></td>
                      <td className="py-2 pr-3"><UsageBar value={s.latest?.cpu_pct} /></td>
                      <td className="py-2 pr-3"><UsageBar value={s.latest?.mem_pct} warn={80} crit={85} /></td>
                      <td className="py-2 pr-3"><UsageBar value={s.latest?.disk_root_pct} /></td>
                      <td className="whitespace-nowrap py-2 text-xs text-slate-500">{formatRelative(s.last_seen_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Active alerts" actions={<Link to="/alerts" className="text-xs text-blue-700 hover:underline">View all</Link>}>
          {alerts.length === 0 ? (
            <Empty>No active alerts.</Empty>
          ) : (
            <ul className="divide-y divide-slate-100">
              {alerts.map((a) => (
                <li key={a.id} className="py-2">
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={a.severity} />
                    <span className="text-xs text-slate-500">{formatRelative(a.opened_at)}</span>
                  </div>
                  <div className="mt-1 text-sm text-slate-800">{a.title}</div>
                  <div className="text-xs capitalize text-slate-500">{a.status}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
