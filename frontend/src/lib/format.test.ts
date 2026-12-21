import { describe, expect, it } from "vitest";
import type { MetricPoint } from "./api";
import { formatBps, formatDuration, formatPct, formatRelative, withGaps } from "./format";

const point = (t: string, cpu = 10): MetricPoint => ({
  t, cpu_pct: cpu, mem_pct: 20, disk_root_pct: 30, net_rx_bps: 1, net_tx_bps: 1, samples: 1,
});

describe("formatters", () => {
  it("formats percentages and missing values", () => {
    expect(formatPct(12.345)).toBe("12.3%");
    expect(formatPct(null)).toBe("–");
  });
  it("scales throughput units", () => {
    expect(formatBps(512)).toBe("512 B/s");
    expect(formatBps(1530)).toBe("1.5 KB/s");
    expect(formatBps(250_000_000)).toBe("250 MB/s");
  });
  it("formats durations", () => {
    expect(formatDuration(59)).toBe("0m");
    expect(formatDuration(3720)).toBe("1h 2m");
    expect(formatDuration(90000)).toBe("1d 1h");
  });
  it("formats relative times", () => {
    const now = Date.parse("2026-12-18T12:00:00Z");
    expect(formatRelative("2026-12-18T11:59:30Z", now)).toBe("30s ago");
    expect(formatRelative("2026-12-18T10:00:00Z", now)).toBe("2h ago");
    expect(formatRelative(null, now)).toBe("never");
  });
});

describe("withGaps", () => {
  it("keeps contiguous points unchanged", () => {
    const out = withGaps([point("2026-12-18T12:00:00Z"), point("2026-12-18T12:00:30Z")], 30);
    expect(out).toHaveLength(2);
    expect(out.every((p) => p.cpu_pct !== null)).toBe(true);
  });
  it("inserts a null break across an outage", () => {
    const out = withGaps([point("2026-12-18T12:00:00Z"), point("2026-12-18T12:10:00Z")], 30);
    expect(out).toHaveLength(3);
    expect(out[1].cpu_pct).toBeNull();
    expect(out[1].ts).toBe(Date.parse("2026-12-18T12:00:30Z"));
  });
});
