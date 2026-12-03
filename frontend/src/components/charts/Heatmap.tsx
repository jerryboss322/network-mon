import { useMemo } from "react";
import { cn } from "@/lib/cn";

export interface HeatmapCell {
  row: string;
  column: string;
  value: number;
  label?: string;
}

export interface HeatmapProps {
  rows: string[];
  columns: string[];
  cells: HeatmapCell[];
  min?: number;
  max?: number;
  className?: string;
  onCellClick?: (cell: HeatmapCell) => void;
}

const ramp = [
  "bg-raised",
  "bg-accent/20",
  "bg-accent/40",
  "bg-warn/60",
  "bg-crit/80",
];

/** Matrix heatmap for availability or activity by device and time bucket. */
export function Heatmap({
  rows,
  columns,
  cells,
  min,
  max,
  className,
  onCellClick,
}: HeatmapProps) {
  const lookup = useMemo(() => {
    const map = new Map<string, HeatmapCell>();
    cells.forEach((cell) => map.set(`${cell.row}|${cell.column}`, cell));
    return map;
  }, [cells]);

  const bounds = useMemo(() => {
    const values = cells.map((cell) => cell.value);
    const low = min ?? (values.length ? Math.min(...values) : 0);
    const high = max ?? (values.length ? Math.max(...values) : 1);
    return { low, span: high - low || 1, high };
  }, [cells, min, max]);

  const toneFor = (value: number): string => {
    const ratio = Math.max(0, Math.min(1, (value - bounds.low) / bounds.span));
    return ramp[Math.min(ramp.length - 1, Math.floor(ratio * ramp.length))];
  };

  return (
    <div className={cn("np-panel overflow-auto", className)}>
      <table className="border-separate border-spacing-1 text-xs">
        <thead>
          <tr>
            <th className="sticky left-0 bg-surface px-2 py-1 text-left text-muted" />
            {columns.map((column) => (
              <th key={column} className="px-2 py-1 font-normal text-muted">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row}>
              <th className="sticky left-0 bg-surface px-2 py-1 text-left font-normal text-muted">
                {row}
              </th>
              {columns.map((column) => {
                const cell = lookup.get(`${row}|${column}`);
                const value = cell?.value ?? null;
                return (
                  <td key={column} className="p-0">
                    <button
                      type="button"
                      disabled={!cell || !onCellClick}
                      onClick={cell ? () => onCellClick?.(cell) : undefined}
                      title={
                        cell
                          ? `${row} · ${column}: ${cell.label ?? value}`
                          : `${row} · ${column}: no data`
                      }
                      aria-label={`${row} ${column}: ${value ?? "no data"}`}
                      className={cn(
                        "h-7 w-10 rounded-sm border border-line/50 transition",
                        cell ? toneFor(value as number) : "bg-raised/40",
                        onCellClick && cell && "hover:ring-1 hover:ring-accent",
                      )}
                    />
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex items-center justify-end gap-2 px-3 pb-2 text-[10px] text-muted">
        <span>{bounds.low}</span>
        {ramp.map((tone, index) => (
          <span key={tone} className={cn("h-2.5 w-5 rounded-sm", tone)} aria-hidden>
            {index === 0 ? "" : ""}
          </span>
        ))}
        <span>{bounds.high}</span>
      </div>
    </div>
  );
}
