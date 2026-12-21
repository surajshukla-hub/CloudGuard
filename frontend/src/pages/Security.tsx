import { Link } from "react-router-dom";
import { CHECK_STATUS, CheckBadge, SimulatedTag, StaleTag, StatusBadge } from "../components/Badges";
import { Card, Empty, ErrorBanner, PageHeader } from "../components/ui";
import { api, type CheckStatus, type Posture } from "../lib/api";
import { formatRelative } from "../lib/format";
import { usePolling } from "../lib/usePolling";

function Total({ status, value }: { status: CheckStatus; value: number }) {
  const s = CHECK_STATUS[status];
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-slate-500">
        <span aria-hidden className="inline-flex h-4 w-4 items-center justify-center rounded-full text-[10px] font-bold text-white" style={{ background: s.color }}>{s.icon}</span>
        {s.label}
      </div>
      <div className="mt-1 text-3xl font-semibold tabular-nums text-slate-900">{value}</div>
    </div>
  );
}

const SHORT: Record<string, string> = {
  firewall: "Firewall",
  ssh_root_login: "SSH root",
  ssh_password_auth: "SSH passwords",
  listening_services: "Exposed services",
  file_permissions: "File perms",
  security_updates: "Updates",
};

export function Security() {
  const { data, error } = usePolling(() => api<Posture>("/security/posture"), [], 15000);

  return (
    <>
      <PageHeader
        title="Security posture"
        subtitle="Latest assessment per server. Unknown means the check could not run; it is never counted as secure."
      />
      <ErrorBanner message={error} />
      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
        {(["failed", "warning", "unknown", "passed"] as CheckStatus[]).map((s) => (
          <Total key={s} status={s} value={data?.totals[s] ?? 0} />
        ))}
      </div>
      {data && (data.servers_stale > 0 || data.servers_never_assessed > 0) && (
        <p className="mb-4 text-sm text-slate-600">
          {data.servers_stale > 0 && <>{data.servers_stale} server(s) have a stale assessment. </>}
          {data.servers_never_assessed > 0 && <>{data.servers_never_assessed} server(s) have never been assessed.</>}
        </p>
      )}

      <Card title="Findings by server">
        {!data ? (
          <Empty>Loading…</Empty>
        ) : data.rows.length === 0 ? (
          <Empty>No servers registered.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="pb-2 pr-3 font-medium">Server</th>
                  {data.check_ids.map((c) => (
                    <th key={c} className="pb-2 pr-3 font-medium" title={data.check_titles[c]}>{SHORT[c] ?? c}</th>
                  ))}
                  <th className="pb-2 font-medium">Assessed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.rows.map((r) => (
                  <tr key={r.server_id}>
                    <td className="py-2 pr-3">
                      <Link to={`/servers/${r.server_id}#security`} className="whitespace-nowrap font-medium text-blue-700 hover:underline">{r.name}</Link>
                      <div className="mt-0.5 flex flex-wrap gap-1">
                        {r.is_simulated && <SimulatedTag />}
                        {r.server_status !== "online" && <StatusBadge status={r.server_status} />}
                      </div>
                    </td>
                    {data.check_ids.map((c) => (
                      <td key={c} className="py-2 pr-3">
                        {r.checks[c] ? <CheckBadge status={r.checks[c]} stale={r.stale} /> : <span className="text-slate-400">–</span>}
                      </td>
                    ))}
                    <td className="whitespace-nowrap py-2 text-xs text-slate-500">
                      {r.assessed_at ? formatRelative(r.assessed_at) : "never"} {r.stale && <StaleTag />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
