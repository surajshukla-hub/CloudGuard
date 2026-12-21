import { useState } from "react";
import { Link } from "react-router-dom";
import { SimulatedTag } from "../components/Badges";
import { Button, Card, Empty, ErrorBanner, PageHeader } from "../components/ui";
import { api, type EventKind, type EventPage, type Server, type SourceSummary } from "../lib/api";
import { formatDateTime, formatRelative } from "../lib/format";
import { usePolling } from "../lib/usePolling";

export const EVENT_LABELS: Record<EventKind, { label: string; tone: string }> = {
  ssh_failed: { label: "SSH login failed", tone: "text-red-800" },
  ssh_success: { label: "SSH login", tone: "text-slate-800" },
  sudo_command: { label: "sudo command", tone: "text-slate-800" },
  sudo_failed: { label: "sudo wrong password", tone: "text-red-800" },
  sudo_denied: { label: "sudo not permitted", tone: "text-red-800" },
};
const PAGE = 50;

export function describeUser(e: { kind: EventKind; username: string | null; user_valid: boolean | null; target_user: string | null }): string {
  if (e.kind === "ssh_failed" && e.user_valid === false) return "invalid user (name withheld)";
  const who = e.username ?? "unknown account";
  return e.target_user ? `${who} → ${e.target_user}` : who;
}

export function Events() {
  const [range, setRange] = useState("24h");
  const [serverId, setServerId] = useState("");
  const [kind, setKind] = useState("");
  const [ip, setIp] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const query = new URLSearchParams({ range, limit: String(PAGE), offset: String(offset) });
  if (serverId) query.set("server_id", serverId);
  if (kind) query.set("kind", kind);
  if (ipFilter) query.set("source_ip", ipFilter);

  const events = usePolling(() => api<EventPage>(`/security/events?${query}`), [query.toString()], 15000);
  const top = usePolling(() => api<SourceSummary[]>(`/security/events/top-sources?range=${range}`), [range], 30000);
  const servers = usePolling(() => api<Server[]>("/servers"), [], 60000);
  const reset = () => setOffset(0);
  const total = events.data?.total ?? 0;

  return (
    <>
      <PageHeader title="Security events"
        subtitle="SSH and sudo activity reported by agents. Minimised: no raw log lines, no command lines, no names of non-existent accounts." />
      <ErrorBanner message={events.error} />

      <div className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3 text-sm">
        <label className="flex flex-col gap-1">
          <span className="text-xs text-slate-500">Time range</span>
          <select value={range} onChange={(e) => { setRange(e.target.value); reset(); }} className="rounded-md border border-slate-300 px-2 py-1">
            <option value="1h">Last hour</option><option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-xs text-slate-500">Server</span>
          <select value={serverId} onChange={(e) => { setServerId(e.target.value); reset(); }} className="rounded-md border border-slate-300 px-2 py-1">
            <option value="">All servers</option>
            {servers.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-xs text-slate-500">Event type</span>
          <select value={kind} onChange={(e) => { setKind(e.target.value); reset(); }} className="rounded-md border border-slate-300 px-2 py-1">
            <option value="">All types</option>
            {(Object.keys(EVENT_LABELS) as EventKind[]).map((k) => <option key={k} value={k}>{EVENT_LABELS[k].label}</option>)}
          </select>
        </label>
        <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); setIpFilter(ip.trim()); reset(); }}>
          <label className="flex flex-col gap-1">
            <span className="text-xs text-slate-500">Source IP</span>
            <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.50" pattern="[0-9a-fA-F:.]*"
              className="w-40 rounded-md border border-slate-300 px-2 py-1 font-mono" />
          </label>
          <Button type="submit">Filter</Button>
          {ipFilter && <Button type="button" onClick={() => { setIp(""); setIpFilter(""); reset(); }}>Clear</Button>}
        </form>
      </div>

      <div className="grid gap-6 xl:grid-cols-3">
        <Card title={`Events (${total})`} className="xl:col-span-2">
          {!events.data ? <Empty>Loading…</Empty> : events.data.items.length === 0 ? <Empty>No events match these filters.</Empty> : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                    <tr><th className="pb-2 pr-3 font-medium">Time</th><th className="pb-2 pr-3 font-medium">Server</th>
                      <th className="pb-2 pr-3 font-medium">Event</th><th className="pb-2 pr-3 font-medium">Account</th>
                      <th className="pb-2 font-medium">Source</th></tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {events.data.items.map((e) => (
                      <tr key={e.id}>
                        <td className="whitespace-nowrap py-2 pr-3 text-xs text-slate-600">{formatDateTime(e.occurred_at)}</td>
                        <td className="py-2 pr-3">
                          <Link to={`/servers/${e.server_id}`} className="whitespace-nowrap text-blue-700 hover:underline">{e.server_name}</Link>
                          {e.server_is_simulated && <div className="mt-0.5"><SimulatedTag /></div>}
                        </td>
                        <td className={`whitespace-nowrap py-2 pr-3 font-medium ${EVENT_LABELS[e.kind].tone}`}>
                          {EVENT_LABELS[e.kind].label}
                          {e.auth_method && <span className="ml-1 text-xs font-normal text-slate-500">({e.auth_method})</span>}
                        </td>
                        <td className="py-2 pr-3 text-xs text-slate-700">{describeUser(e)}</td>
                        <td className="py-2 font-mono text-xs">
                          {e.source_ip ? (
                            <button className="text-blue-700 hover:underline" onClick={() => { setIp(e.source_ip!); setIpFilter(e.source_ip!); reset(); }}>
                              {e.source_ip}
                            </button>
                          ) : <span className="text-slate-400">local</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-3 flex items-center justify-between text-xs text-slate-500">
                <span>{offset + 1}–{Math.min(offset + PAGE, total)} of {total}</span>
                <span className="flex gap-2">
                  <Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</Button>
                  <Button disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</Button>
                </span>
              </div>
            </>
          )}
        </Card>

        <Card title="Top sources of failed SSH logins">
          {!top.data?.length ? <Empty>No failed SSH logins in this range.</Empty> : (
            <ul className="divide-y divide-slate-100 text-sm">
              {top.data.map((s) => (
                <li key={s.source_ip} className="flex items-center justify-between gap-2 py-2">
                  <button className="font-mono text-blue-700 hover:underline" onClick={() => { setIp(s.source_ip); setIpFilter(s.source_ip); setKind("ssh_failed"); reset(); }}>
                    {s.source_ip}
                  </button>
                  <span className="text-right text-xs text-slate-600">
                    <span className="font-semibold tabular-nums text-slate-900">{s.failures}</span> failures · {s.servers} server(s)
                    <span className="block text-slate-400">last {formatRelative(s.last_at)}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-xs text-slate-500">5 or more failures from one address within 5 minutes opens a critical alert.</p>
        </Card>
      </div>
    </>
  );
}
