import { useMemo } from "react";
import { cn } from "@/lib/cn";

export interface HistogramProps {
  values: number[];
  buckets?: number;
  height?: number;
  color?: string;
  className?: string;
  label?: string;
}

export interface HistogramBucket {
  from: number;
  to: number;
  count: number;
}

/** Build equal-width frequency buckets from a sample of numeric observations. */
// eslint-disable-next-line react-refresh/only-export-components
export function buildHistogram(values: number[], buckets = 12): HistogramBucket[] {
  const count = Math.max(1, Math.min(60, buckets));
  if (!values.length) return [];
  const min = Math.min(...values);
  const max = Math.max(...values);
  const width = (max - min) / count || 1;
  const result: HistogramBucket[] = Array.from({ length: count }, (_, index) => ({
    from: min + index * width,
    to: min + (index + 1) * width,
    count: 0,
  }));
  values.forEach((value) => {
    const index = Math.min(count - 1, Math.max(0, Math.floor((value - min) / width)));
    result[index].count += 1;
  });
  return result;
}

/** Frequency distribution bar chart with hover labels and a baseline axis. */
export function Histogram({
  values,
  buckets = 12,
  height = 140,
  color = "rgb(var(--np-accent))",
  className,
  label = "Observations",
}: HistogramProps) {
  const data = useMemo(
    () => buildHistogram(values, buckets),
    [values, buckets],
  );
  const peak = Math.max(1, ...data.map((bucket) => bucket.count));

  if (!data.length) {
    return (
      <div
        className={cn(
          "flex items-center justify-center text-xs text-muted",
          className,
        )}
        style={{ height }}
      >
        No samples available
      </div>
    );
  }

  return (
    <div className={cn("flex flex-col gap-2", className)}>
      <div className="flex items-end gap-0.5" style={{ height }} role="img" aria-label={label}>
        {data.map((bucket) => (
          <div
            key={bucket.from}
            className="group relative flex-1 rounded-t-sm transition-opacity hover:opacity-80"
            style={{
              height: `${Math.max(2, (bucket.count / peak) * 100)}%`,
              backgroundColor: color,
            }}
            title={`${bucket.from.toFixed(1)}–${bucket.to.toFixed(1)}: ${bucket.count}`}
          >
            <span className="pointer-events-none absolute -top-6 left-1/2 z-10 hidden -translate-x-1/2 whitespace-nowrap rounded bg-raised px-1.5 py-0.5 text-[10px] text-text group-hover:block">
              {bucket.count}
            </span>
          </div>
        ))}
      </div>
      <div className="flex justify-between text-[10px] text-muted">
        <span>{data[0].from.toFixed(1)}</span>
        <span>{data[data.length - 1].to.toFixed(1)}</span>
      </div>
    </div>
  );
}
