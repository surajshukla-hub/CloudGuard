import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { ChartPoint } from "../lib/format";

export interface SeriesSpec {
  key: keyof ChartPoint;
  name: string;
  color: string;
}

interface Props {
  data: ChartPoint[];
  series: SeriesSpec[];
  rangeSeconds: number;
  yFormatter: (v: number) => string;
  percent?: boolean;
  threshold?: { value: number; label: string };
  height?: number;
}

function tickFormatter(rangeSeconds: number) {
  return (ts: number) =>
    new Date(ts).toLocaleString(undefined,
      rangeSeconds > 86400
        ? { day: "2-digit", month: "short", hour: "2-digit" }
        : { hour: "2-digit", minute: "2-digit" });
}

/** One-axis time-series chart: 2px lines, recessive grid, crosshair tooltip. */
export function MetricChart({ data, series, rangeSeconds, yFormatter, percent, threshold, height = 220 }: Props) {
  const end = Date.now();
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis
            dataKey="ts"
            type="number"
            scale="time"
            domain={[end - rangeSeconds * 1000, end]}
            tickFormatter={tickFormatter(rangeSeconds)}
            stroke="var(--axis)"
            tick={{ fill: "var(--text-secondary)", fontSize: 11 }}
            minTickGap={40}
          />
          <YAxis
            domain={percent ? [0, 100] : [0, "auto"]}
            tickFormatter={yFormatter}
            stroke="var(--axis)"
            tick={{ fill: "var(--text-secondary)", fontSize: 11 }}
            width={percent ? 44 : 72}
          />
          <Tooltip
            labelFormatter={(ts) => new Date(Number(ts)).toLocaleString()}
            formatter={(v) => (typeof v === "number" ? yFormatter(v) : "–")}
            contentStyle={{ fontSize: 12, borderColor: "#e2e8f0", color: "var(--text-primary)" }}
            cursor={{ stroke: "var(--axis)", strokeWidth: 1 }}
          />
          {series.length > 1 && (
            <Legend iconType="plainline" wrapperStyle={{ fontSize: 12, color: "var(--text-secondary)" }} />
          )}
          {threshold && (
            <ReferenceLine
              y={threshold.value}
              stroke="var(--text-secondary)"
              strokeDasharray="4 4"
              label={{ value: threshold.label, position: "insideTopRight", fill: "var(--text-secondary)", fontSize: 11 }}
            />
          )}
          {series.map((s) => (
            <Line
              key={String(s.key)}
              type="monotone"
              dataKey={s.key as string}
              name={s.name}
              stroke={s.color}
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4 }}
              isAnimationActive={false}
              connectNulls={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
