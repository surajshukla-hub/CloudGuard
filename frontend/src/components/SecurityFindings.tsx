import { useState } from "react";
import { api, type CheckResult, type ServerSecurity } from "../lib/api";
import { formatDateTime, formatRelative } from "../lib/format";
import { CheckBadge, StaleTag } from "./Badges";
import { Button, Card, Empty, ErrorBanner } from "./ui";

const REASONS: Record<string, string> = {
  permission_denied: "The agent lacks the permission needed (check the sudoers rule / journal groups).",
  unsupported_os: "Only Ubuntu 24.04 LTS is supported.",
  command_failed: "The command behind this check failed.",
  not_installed: "The tool this check relies on is not installed.",
  stale_data: "The data the check relies on is out of date.",
  limited_evidence: "Based on configuration files only; live state could not be read.",
  no_policy: "No allowlist configured for this server.",
};

type Socket = { proto: string; port: number; address: string; scope: string };
type FileRow = { path: string; mode?: string; owner?: string; group?: string; ok: boolean; issue: string | null };

function Evidence({ evidence }: { evidence: Record<string, unknown> }) {
  const sockets = evidence.sockets as Socket[] | undefined;
  const files = evidence.files as FileRow[] | undefined;
  const rest = Object.entries(evidence).filter(([k]) => k !== "sockets" && k !== "files");
  return (
    <div className="mt-2 space-y-2 text-xs text-slate-700">
      {rest.length > 0 && (
        <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1">
          {rest.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-mono text-slate-500">{k}</dt>
              <dd className="break-words font-mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
            </div>
          ))}
        </dl>
      )}
      {sockets && (
        <table className="w-full max-w-md font-mono">
          <thead className="text-left text-slate-500"><tr><th>proto/port</th><th>address</th><th>scope</th></tr></thead>
          <tbody>
            {sockets.map((s, i) => (
              <tr key={i}><td>{s.proto}/{s.port}</td><td>{s.address}</td><td>{s.scope}</td></tr>
            ))}
          </tbody>
        </table>
      )}
      {files && (
        <div className="overflow-x-auto">
          <table className="w-full font-mono">
            <thead className="text-left text-slate-500"><tr><th>path</th><th>mode</th><th>owner:group</th><th>issue</th></tr></thead>
            <tbody>
              {files.map((f) => (
                <tr key={f.path} className={f.ok ? "" : "text-red-800"}>
                  <td className="pr-3">{f.path}</td><td className="pr-3">{f.mode ?? "–"}</td>
                  <td className="pr-3">{f.owner ? `${f.owner}:${f.group}` : "–"}</td><td>{f.issue ?? "ok"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AllowlistEditor({ serverId, current, exposed, onSaved }: {
  serverId: string;
  current: string[] | null;
  exposed: string[];
  onSaved: (s: ServerSecurity) => void;
}) {
  const [text, setText] = useState((current ?? []).join(", "));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save(entries: string[] | null) {
    setBusy(true);
    setError(null);
    try {
      onSaved(await api<ServerSecurity>(`/servers/${serverId}/service-allowlist`, { method: "PUT", body: { entries } }));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Saving failed");
    } finally {
      setBusy(false);
    }
  }
  const parsed = () => text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

  return (
    <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3">
      <label htmlFor="allowlist" className="block text-xs font-medium text-slate-700">
        Expected exposed services (allowlist)
      </label>
      <ErrorBanner message={error} />
      <input id="allowlist" value={text} onChange={(e) => setText(e.target.value)} placeholder="tcp/22, tcp/443"
        className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-sm" />
      <div className="mt-2 flex flex-wrap gap-2">
        <Button variant="primary" disabled={busy} onClick={() => void save(parsed())}>Save allowlist</Button>
        {exposed.length > 0 && (
          <Button disabled={busy} onClick={() => setText(exposed.join(", "))}>Use currently exposed</Button>
        )}
        {current !== null && <Button disabled={busy} onClick={() => { setText(""); void save(null); }}>Remove policy</Button>}
      </div>
      <p className="mt-2 text-xs text-slate-500">
        Loopback-only services are ignored. Anything else that listens and is not listed fails this check.
      </p>
    </div>
  );
}

function exposedServices(r: CheckResult | undefined): string[] {
  const sockets = (r?.evidence.sockets as Socket[] | undefined) ?? [];
  return [...new Set(sockets.filter((s) => s.scope !== "loopback").map((s) => `${s.proto}/${s.port}`))];
}

export function SecurityFindings({ serverId, data, isAdmin, onChange }: {
  serverId: string;
  data: ServerSecurity | null;
  isAdmin: boolean;
  onChange: (s: ServerSecurity) => void;
}) {
  if (!data) return <Card title="Security findings"><Empty>Loading…</Empty></Card>;
  const listening = data.results.find((r) => r.check_id === "listening_services");
  return (
    <Card
      title="Security findings"
      actions={
        <span className="flex items-center gap-2 text-xs text-slate-500">
          {data.stale && <StaleTag />}
          {data.assessed_at ? `Assessed ${formatRelative(data.assessed_at)}` : "Never assessed"}
        </span>
      }
    >
      {data.results.length === 0 ? (
        <Empty>No security assessment received yet. Agents send one at start-up and every 15 minutes.</Empty>
      ) : (
        <ul className="divide-y divide-slate-100">
          {data.results.map((r) => (
            <li key={r.check_id} className="py-3">
              <div className="flex flex-wrap items-start gap-x-4 gap-y-1">
                <div className="w-28 shrink-0"><CheckBadge status={r.status} stale={r.stale} /></div>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium text-slate-900">{r.title}</div>
                  <div className="text-sm text-slate-700">{r.summary}</div>
                  {r.reason && REASONS[r.reason] && (
                    <div className="mt-0.5 text-xs text-slate-500">{REASONS[r.reason]}</div>
                  )}
                  <details className="mt-1">
                    <summary className="cursor-pointer text-xs text-blue-700">Evidence</summary>
                    <Evidence evidence={r.evidence} />
                    <div className="mt-1 text-[11px] text-slate-400">
                      Collected {formatDateTime(r.collected_at)} · check v{r.check_version}
                    </div>
                  </details>
                  {r.check_id === "listening_services" && isAdmin && (
                    <AllowlistEditor serverId={serverId} current={data.service_allowlist}
                      exposed={exposedServices(listening)} onSaved={onChange} />
                  )}
                  {r.check_id === "listening_services" && !isAdmin && data.service_allowlist && (
                    <div className="mt-1 text-xs text-slate-500">Allowlist: {data.service_allowlist.join(", ")}</div>
                  )}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
