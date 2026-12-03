import { useMemo } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart as RechartsBarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { cn } from "@/lib/cn";
import { formatNumber } from "@/lib/format";

export interface SeriesPoint {
  timestamp: string | null;
  avg: number;
  min?: number;
  max?: number;
}

/** Lightweight inline SVG sparkline for compact metric cards. */
export function Sparkline({
  values,
  tone = "accent",
  className,
}: {
  values: number[];
  tone?: "accent" | "ok" | "warn" | "crit";
  className?: string;
}) {
  const { path, stroke } = useMemo(() => {
    const width = 120;
    const height = 32;
    if (values.length < 2) return { path: "", stroke: "rgb(var(--np-accent))" };
    const min = Math.min(...values);
    const max = Math.max(...values);
    const span = max - min || 1;
    const step = width / (values.length - 1);
    const d = values
      .map((v, i) => {
        const x = i * step;
        const y = height - ((v - min) / span) * (height - 4) - 2;
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
    const colors = {
      accent: "rgb(var(--np-accent))",
      ok: "rgb(var(--np-ok))",
      warn: "rgb(var(--np-warn))",
      crit: "rgb(var(--np-crit))",
    };
    return { path: d, stroke: colors[tone] };
  }, [values, tone]);

  if (!path) return <div className={cn("h-8", className)} />;
  return (
    <svg
      viewBox="0 0 120 32"
      preserveAspectRatio="none"
      className={cn("h-8 w-full", className)}
      aria-hidden
    >
      <path d={path} fill="none" stroke={stroke} strokeWidth={1.5} strokeLinejoin="round" />
    </svg>
  );
}

/** Full time-series area chart with min/max band and hover tooltip. */
export function TimeSeriesChart({
  data,
  height = 240,
  unit = "",
}: {
  data: SeriesPoint[];
  height?: number;
  unit?: string;
}) {
  if (!data.length) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-muted">
        No data in this window
      </div>
    );
  }
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="np-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="rgb(var(--np-accent))" stopOpacity={0.35} />
              <stop offset="100%" stopColor="rgb(var(--np-accent))" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="rgb(var(--np-line))" strokeDasharray="2 4" vertical={false} />
          <XAxis
            dataKey="timestamp"
            tick={{ fill: "rgb(var(--np-muted))", fontSize: 11 }}
            tickFormatter={(v: string) => new Date(v).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            minTickGap={40}
            stroke="rgb(var(--np-line))"
          />
          <YAxis
            tick={{ fill: "rgb(var(--np-muted))", fontSize: 11 }}
            stroke="rgb(var(--np-line))"
            width={48}
          />
          <Tooltip
            contentStyle={{
              background: "rgb(var(--np-surface))",
              border: "1px solid rgb(var(--np-line))",
              borderRadius: 8,
              fontSize: 12,
            }}
            labelStyle={{ color: "rgb(var(--np-muted))" }}
            formatter={(v: number) => [`${formatNumber(v, 2)}${unit}`, "avg"]}
          />
          <Area
            type="monotone"
            dataKey="avg"
            stroke="rgb(var(--np-accent))"
            strokeWidth={2}
            fill="url(#np-area)"
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Radial gauge for a single 0–100 percentage (availability, compliance, CPU). */
export function Gauge({
  value,
  label,
  tone = "accent",
}: {
  value: number | null;
  label?: string;
  tone?: "accent" | "ok" | "warn" | "crit";
}) {
  const pct = Math.max(0, Math.min(100, value ?? 0));
  const radius = 42;
  const circumference = Math.PI * radius;
  const dash = (pct / 100) * circumference;
  const colors = {
    accent: "rgb(var(--np-accent))",
    ok: "rgb(var(--np-ok))",
    warn: "rgb(var(--np-warn))",
    crit: "rgb(var(--np-crit))",
  };
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 120 70" className="w-40">
        <path
          d="M18 62 A42 42 0 0 1 102 62"
          fill="none"
          stroke="rgb(var(--np-line))"
          strokeWidth={8}
          strokeLinecap="round"
        />
        <path
          d="M18 62 A42 42 0 0 1 102 62"
          fill="none"
          stroke={colors[tone]}
          strokeWidth={8}
          strokeLinecap="round"
          strokeDasharray={`${dash} ${circumference}`}
        />
        <text
          x="60"
          y="58"
          textAnchor="middle"
          className="np-mono"
          fontSize="20"
          fill="rgb(var(--np-text))"
        >
          {value === null ? "—" : `${pct.toFixed(0)}%`}
        </text>
      </svg>
      {label && <p className="mt-1 text-xs text-muted">{label}</p>}
    </div>
  );
}

/** Multi-series line chart for comparing several metrics over time. */
export function MultiLineChart({
  data,
  series,
  height = 240,
  unit = "",
}: {
  data: Array<{ timestamp: string } & Record<string, number>>;
  series: Array<{ key: string; label: string }>;
  height?: number;
  unit?: string;
}) {
  if (!data.length) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-muted">
        No data in this window
      </div>
    );
  }
  const colors = ["rgb(var(--np-accent))", "rgb(var(--np-ok))", "rgb(var(--np-warn))", "rgb(var(--np-crit))"];
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 24, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="np-line-gradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="rgb(var(--np-accent))" stopOpacity={0.15} />
              <stop offset="100%" stopColor="rgb(var(--np-accent))" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="rgb(var(--np-line))" strokeDasharray="2 4" vertical={false} />
          <XAxis
            dataKey="timestamp"
            tick={{ fill: "rgb(var(--np-muted))", fontSize: 11 }}
            tickFormatter={(v: string) => new Date(v).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            minTickGap={40}
            stroke="rgb(var(--np-line))"
          />
          <YAxis tick={{ fill: "rgb(var(--np-muted))", fontSize: 11 }} stroke="rgb(var(--np-line))" width={48} />
          <Tooltip
            contentStyle={{
              background: "rgb(var(--np-surface))",
              border: "1px solid rgb(var(--np-line))",
              borderRadius: 8,
              fontSize: 12,
            }}
            labelStyle={{ color: "rgb(var(--np-muted))" }}
            formatter={(value) => `${String(value)}${unit}`}
          />
          {series.map((s, i) => (
            <Line key={s.key} type="monotone" dataKey={s.key} stroke={colors[i % colors.length]} strokeWidth={2} />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Horizontal bar chart for ranked metric lists (top talkers, top devices). */
export function BarChart({
  data,
  valueKey,
  labelKey = "label",
  height = 240,
  unit = "",
}: {
  data: Array<{ label?: string; name?: string } & Record<string, number>>;
  valueKey: string;
  labelKey?: string;
  height?: number;
  unit?: string;
}) {
  if (!data.length) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-muted">
        No data in this window
      </div>
    );
  }
  const sorted = [...data].sort((a, b) => b[valueKey] - a[valueKey]);
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsBarChart data={sorted} margin={{ top: 8, right: 8, left: 96, bottom: 0 }}>
          <CartesianGrid stroke="rgb(var(--np-line))" strokeDasharray="2 4" horizontal={false} />
          <YAxis dataKey={labelKey} tick={{ fill: "rgb(var(--np-text))", fontSize: 11 }} width={96} />
          <XAxis tick={{ fill: "rgb(var(--np-muted))", fontSize: 11 }} stroke="rgb(var(--np-line))" />
          <Tooltip
            labelStyle={{ color: "rgb(var(--np-muted))" }}
            formatter={(value) => `${String(value)}${unit}`}
          />
          <Bar dataKey={valueKey} fill="rgb(var(--np-accent))" radius={[4, 4, 0, 0]} isAnimationActive={false} />
        </RechartsBarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Donut chart for composition breakdowns (status counts, severity mix). */
export function DonutChart({
  data,
  height = 200,
}: {
  data: Array<{ name: string; value: number }>;
  height?: number;
}) {
  const total = data.reduce((sum, d) => sum + d.value, 0);
  if (!data.length || total <= 0) {
    return (
      <div className="flex h-40 items-center justify-center text-xs text-muted">
        No data in this window
      </div>
    );
  }
  const colors = ["rgb(var(--np-accent))", "rgb(var(--np-ok))", "rgb(var(--np-warn))", "rgb(var(--np-crit))", "rgb(var(--np-muted))"];
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Tooltip
            contentStyle={{
              background: "rgb(var(--np-surface))",
              border: "1px solid rgb(var(--np-line))",
              borderRadius: 8,
              fontSize: 12,
            }}
            labelStyle={{ color: "rgb(var(--np-muted))" }}
            formatter={(value: number) => `${((value / total) * 100).toFixed(1)}%`}
          />
          <Pie
            dataKey="value"
            nameKey="name"
            cx="50%"
            cy="50%"
            innerRadius={60}
            outerRadius={80}
            fill="#8884d8"
            data={data}
            stroke="rgb(var(--np-bg))"
            strokeWidth={2}
          >
            {data.map((_, index) => (
              <Cell key={`cell-${index}`} fill={colors[index % colors.length]} />
            ))}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}