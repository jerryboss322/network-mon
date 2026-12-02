import type { ReactNode } from "react";
import { ArrowDownRight, ArrowUpRight } from "lucide-react";
import { cn } from "@/lib/cn";
import { Sparkline } from "./Charts";

export interface MetricCardProps {
  label: string;
  value: string | number;
  delta?: number;
  deltaLabel?: string;
  trend?: number[];
  tone?: "accent" | "ok" | "warn" | "crit";
  icon?: ReactNode;
  className?: string;
}

/** Compact KPI card with trend arrow and optional inline sparkline. */
export function MetricCard({
  label,
  value,
  delta,
  deltaLabel,
  trend,
  tone = "accent",
  icon,
  className,
}: MetricCardProps) {
  const positive = (delta ?? 0) >= 0;
  return (
    <div className={cn("np-panel flex flex-col gap-2 p-4", className)}>
      <div className="flex items-center justify-between text-xs text-muted">
        <span>{label}</span>
        {icon && <span aria-hidden>{icon}</span>}
      </div>
      <div className="flex items-end justify-between gap-2">
        <span className="text-2xl font-semibold text-text">{value}</span>
        {trend && trend.length > 1 && (
          <Sparkline values={trend} tone={tone} className="h-8 w-24" />
        )}
      </div>
      {delta !== undefined && (
        <div
          className={cn(
            "flex items-center gap-1 text-xs",
            positive ? "text-ok" : "text-crit",
          )}
        >
          {positive ? <ArrowUpRight size={14} /> : <ArrowDownRight size={14} />}
          <span>
            {positive ? "+" : ""}
            {delta.toFixed(1)}%
          </span>
          {deltaLabel && <span className="text-muted">{deltaLabel}</span>}
        </div>
      )}
    </div>
  );
}
