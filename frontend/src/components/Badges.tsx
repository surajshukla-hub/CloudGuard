import type { AlertStatus, CheckStatus, ServerStatus } from "../lib/api";

// Status colours never carry meaning alone: every badge has an icon and a text label.
const SERVER_STATUS: Record<ServerStatus, { label: string; icon: string; color: string }> = {
  online: { label: "Online", icon: "●", color: "var(--status-good)" },
  offline: { label: "Offline", icon: "✕", color: "var(--status-critical)" },
  pending: { label: "Awaiting first report", icon: "◌", color: "#8a8a8a" },
  revoked: { label: "Key revoked", icon: "⊘", color: "#8a8a8a" },
};

export function StatusBadge({ status }: { status: ServerStatus }) {
  const s = SERVER_STATUS[status];
  return (
    <span
      className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-slate-200 bg-white px-2 py-0.5 text-xs font-medium text-slate-700"
      data-testid={`status-${status}`}
    >
      <span aria-hidden style={{ color: s.color }}>
        {s.icon}
      </span>
      {s.label}
    </span>
  );
}

const SEVERITY = {
  critical: { label: "Critical", icon: "▲", color: "var(--status-critical)" },
  warning: { label: "Warning", icon: "!", color: "#b77900" },
} as const;

export function SeverityBadge({ severity }: { severity: string }) {
  const s = SEVERITY[severity as keyof typeof SEVERITY] ?? SEVERITY.warning;
  return (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-800">
      <span
        aria-hidden
        className="inline-flex h-4 w-4 items-center justify-center rounded-full text-[10px] text-white"
        style={{ background: s.color }}
      >
        {s.icon}
      </span>
      {s.label}
    </span>
  );
}

const ALERT_STATUS: Record<AlertStatus, string> = {
  open: "bg-red-50 text-red-800 border-red-200",
  acknowledged: "bg-amber-50 text-amber-900 border-amber-200",
  resolved: "bg-slate-50 text-slate-600 border-slate-200",
};

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  return (
    <span className={`rounded border px-1.5 py-0.5 text-xs font-medium capitalize ${ALERT_STATUS[status]}`}>
      {status}
    </span>
  );
}

export function SimulatedTag() {
  return (
    <span
      title="Synthetic data from the CloudGuard simulator, not a real host"
      className="rounded border border-violet-200 bg-violet-50 px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide text-violet-800"
    >
      Simulated
    </span>
  );
}

// ---- Batch 2: security check status (icon + text, never colour alone) -------------

export const CHECK_STATUS: Record<CheckStatus, { label: string; icon: string; color: string }> = {
  passed: { label: "Passed", icon: "✓", color: "var(--status-good)" },
  warning: { label: "Warning", icon: "!", color: "#b77900" },
  failed: { label: "Failed", icon: "✕", color: "var(--status-critical)" },
  unknown: { label: "Unknown", icon: "?", color: "#8a8a8a" },
};

export function CheckBadge({ status, stale = false, compact = false }: {
  status: CheckStatus;
  stale?: boolean;
  compact?: boolean;
}) {
  const s = CHECK_STATUS[status];
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap text-xs font-medium ${stale ? "opacity-60" : ""} text-slate-800`}
      data-testid={`check-${status}`}
      title={stale ? `${s.label} (stale: not re-assessed recently)` : s.label}
    >
      <span aria-hidden className="inline-flex h-4 w-4 items-center justify-center rounded-full text-[10px] font-bold text-white"
        style={{ background: s.color }}>
        {s.icon}
      </span>
      {compact ? <span className="sr-only">{s.label}</span> : s.label}
      {stale && !compact && <span className="text-slate-500">(stale)</span>}
    </span>
  );
}

export function StaleTag() {
  return (
    <span title="No fresh assessment received: results may be out of date and do not open or resolve alerts"
      className="rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide text-amber-900">
      Stale
    </span>
  );
}
