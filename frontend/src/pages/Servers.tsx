import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { SimulatedTag, StatusBadge } from "../components/Badges";
import { Button, Card, Empty, ErrorBanner, Modal, PageHeader } from "../components/ui";
import { api, type Server, type ServerWithKey } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatRelative } from "../lib/format";
import { usePolling } from "../lib/usePolling";

/** Shows a freshly issued agent key exactly once. */
export function KeyReveal({ result, onDone }: { result: ServerWithKey; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <p className="mb-3 text-sm text-slate-700">
        Agent key for <strong>{result.server.name}</strong>. Copy it now: it is stored only as a hash and
        will <strong>not be shown again</strong>.
      </p>
      <div className="mb-3 break-all rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-xs" data-testid="api-key">
        {result.api_key}
      </div>
      <div className="flex justify-end gap-2">
        <Button
          onClick={() => {
            void navigator.clipboard?.writeText(result.api_key).then(() => setCopied(true));
          }}
        >
          {copied ? "Copied" : "Copy key"}
        </Button>
        <Button variant="primary" onClick={onDone}>I have stored the key</Button>
      </div>
    </div>
  );
}

function RegisterForm({ onCreated }: { onCreated: (r: ServerWithKey) => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [simulated, setSimulated] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onCreated(await api<ServerWithKey>("/servers", {
        method: "POST",
        body: { name, description: description || null, is_simulated: simulated },
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit}>
      <ErrorBanner message={error} />
      <label className="mb-1 block text-sm font-medium" htmlFor="srv-name">Name</label>
      <input id="srv-name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={64}
        pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}" placeholder="web-01"
        className="mb-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm" />
      <p className="mb-4 text-xs text-slate-500">Letters, digits, '.', '_' or '-'.</p>
      <label className="mb-1 block text-sm font-medium" htmlFor="srv-desc">Description (optional)</label>
      <input id="srv-desc" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={255}
        className="mb-4 w-full rounded-md border border-slate-300 px-3 py-2 text-sm" />
      <label className="mb-6 flex items-start gap-2 text-sm">
        <input type="checkbox" checked={simulated} onChange={(e) => setSimulated(e.target.checked)} className="mt-0.5" />
        <span>
          Simulated agent
          <span className="block text-xs text-slate-500">Tick for the load simulator, so its data is always labelled as synthetic.</span>
        </span>
      </label>
      <div className="flex justify-end">
        <Button variant="primary" disabled={busy}>{busy ? "Registering…" : "Register and issue key"}</Button>
      </div>
    </form>
  );
}

export function Servers() {
  const { isAdmin } = useAuth();
  const { data, error, reload } = usePolling(() => api<Server[]>("/servers"), [], 15000);
  const [registerOpen, setRegisterOpen] = useState(false);
  const [issued, setIssued] = useState<ServerWithKey | null>(null);

  function closeModal() {
    setRegisterOpen(false);
    setIssued(null);
    void reload();
  }

  return (
    <>
      <PageHeader
        title="Servers"
        subtitle="Monitored hosts and their agent credentials."
        actions={isAdmin && <Button variant="primary" onClick={() => setRegisterOpen(true)}>Register server</Button>}
      />
      <ErrorBanner message={error} />
      <Card>
        {!data || data.length === 0 ? (
          <Empty>{data ? "No servers registered yet." : "Loading…"}</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="pb-2 font-medium">Name</th>
                  <th className="pb-2 font-medium">Status</th>
                  <th className="pb-2 font-medium">Host</th>
                  <th className="pb-2 font-medium">Agent</th>
                  <th className="pb-2 font-medium">Key</th>
                  <th className="pb-2 font-medium">Last seen</th>
                  <th className="pb-2 font-medium">Alerts</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-3">
                      <Link to={`/servers/${s.id}`} className="whitespace-nowrap font-medium text-blue-700 hover:underline">{s.name}</Link>
                      {s.is_simulated && <span className="ml-2"><SimulatedTag /></span>}
                      {s.description && <div className="text-xs text-slate-500">{s.description}</div>}
                    </td>
                    <td className="py-2 pr-3"><StatusBadge status={s.status} /></td>
                    <td className="py-2 pr-3 text-xs text-slate-600">
                      {s.hostname ?? "–"}
                      {s.os_name && <div className="text-slate-400">{s.os_name} {s.os_version}</div>}
                    </td>
                    <td className="py-2 pr-3 text-xs text-slate-600">{s.agent_version ?? "–"}</td>
                    <td className="py-2 pr-3 font-mono text-xs text-slate-500">cgk_{s.api_key_prefix}_…</td>
                    <td className="py-2 pr-3 text-xs text-slate-500">{formatRelative(s.last_seen_at)}</td>
                    <td className="py-2 tabular-nums">{s.active_alerts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal open={registerOpen} title={issued ? "Agent key issued" : "Register server"} onClose={closeModal}>
        {issued ? <KeyReveal result={issued} onDone={closeModal} /> : <RegisterForm onCreated={setIssued} />}
      </Modal>
    </>
  );
}
