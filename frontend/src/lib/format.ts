import type { MetricPoint } from "./api";

export function formatPct(v: number | null | undefined): string {
  return v === null || v === undefined ? "–" : `${v.toFixed(1)}%`;
}

export function formatBps(v: number | null | undefined): string {
  if (v === null || v === undefined) return "–";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let i = 0;
  let n = v;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "–";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "–";
  return new Date(iso).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export type ChartPoint = Omit<MetricPoint, "t" | "cpu_pct" | "mem_pct" | "disk_root_pct"> & {
  ts: number;
  cpu_pct: number | null;
  mem_pct: number | null;
  disk_root_pct: number | null;
};

/**
 * Converts API points for charting and inserts null points where the agent was
 * silent for more than two buckets, so lines break instead of drawing a false
 * straight segment across an outage.
 */
export function withGaps(points: MetricPoint[], bucketSeconds: number): ChartPoint[] {
  const out: ChartPoint[] = [];
  const maxGapMs = bucketSeconds * 2 * 1000;
  let prev: number | null = null;
  for (const p of points) {
    const ts = new Date(p.t).getTime();
    if (prev !== null && ts - prev > maxGapMs) {
      out.push({
        ts: prev + bucketSeconds * 1000,
        cpu_pct: null,
        mem_pct: null,
        disk_root_pct: null,
        net_rx_bps: null,
        net_tx_bps: null,
        samples: 0,
      });
    }
    out.push({ ...p, ts });
    prev = ts;
  }
  return out;
}
