import { cn } from "@/lib/cn";
import { statusToTone, type HealthTone } from "@/lib/format";

const toneClass: Record<HealthTone, string> = {
  ok: "bg-ok",
  warn: "bg-warn",
  crit: "bg-crit",
  info: "bg-info",
  muted: "bg-muted",
};

const glowClass: Record<HealthTone, string> = {
  ok: "shadow-[0_0_8px_rgb(var(--np-ok)/0.7)]",
  warn: "shadow-[0_0_8px_rgb(var(--np-warn)/0.7)]",
  crit: "shadow-[0_0_8px_rgb(var(--np-crit)/0.7)]",
  info: "shadow-[0_0_8px_rgb(var(--np-info)/0.7)]",
  muted: "",
};

export interface StatusDotProps {
  status?: string | null;
  tone?: HealthTone;
  pulse?: boolean;
  className?: string;
  label?: string;
}

/** LED-style status indicator. Colour encodes real state, never decoration. */
export function StatusDot({ status, tone, pulse, className, label }: StatusDotProps) {
  const resolved = tone ?? statusToTone(status);
  return (
    <span
      role="img"
      aria-label={label ?? status ?? resolved}
      className={cn(
        "inline-block h-2.5 w-2.5 shrink-0 rounded-full",
        toneClass[resolved],
        glowClass[resolved],
        pulse && "animate-pulse-dot",
        className,
      )}
    />
  );
}

const badgeTone: Record<HealthTone, string> = {
  ok: "bg-ok/12 text-ok border-ok/30",
  warn: "bg-warn/12 text-warn border-warn/30",
  crit: "bg-crit/12 text-crit border-crit/30",
  info: "bg-info/12 text-info border-info/30",
  muted: "bg-raised text-muted border-line",
};

export interface BadgeProps {
  children: React.ReactNode;
  status?: string | null;
  tone?: HealthTone;
  className?: string;
}

/** Compact status pill for tables and headers. */
export function Badge({ children, status, tone, className }: BadgeProps) {
  const resolved = tone ?? statusToTone(status);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium",
        badgeTone[resolved],
        className,
      )}
    >
      <StatusDot tone={resolved} />
      {children ?? status}
    </span>
  );
}