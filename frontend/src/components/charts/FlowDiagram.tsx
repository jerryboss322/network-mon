import { useMemo } from "react";
import { cn } from "@/lib/cn";

export interface FlowLink {
  source: string;
  target: string;
  value: number;
}

export interface FlowDiagramProps {
  links: FlowLink[];
  className?: string;
  height?: number;
}

interface Layout {
  sources: string[];
  targets: string[];
  total: number;
  sourceTotals: Map<string, number>;
  targetTotals: Map<string, number>;
}

/** Compute stable left/right node lists and totals for a bipartite flow diagram. */
// eslint-disable-next-line react-refresh/only-export-components
export function layoutFlows(links: FlowLink[]): Layout {
  const sources: string[] = [];
  const targets: string[] = [];
  const sourceTotals = new Map<string, number>();
  const targetTotals = new Map<string, number>();
  let total = 0;
  links.forEach(({ source, target, value }) => {
    if (!sources.includes(source)) sources.push(source);
    if (!targets.includes(target)) targets.push(target);
    sourceTotals.set(source, (sourceTotals.get(source) ?? 0) + value);
    targetTotals.set(target, (targetTotals.get(target) ?? 0) + value);
    total += value;
  });
  return { sources, targets, total, sourceTotals, targetTotals };
}

/** Lightweight SVG Sankey-style diagram for traffic or dependency flows. */
export function FlowDiagram({
  links,
  className,
  height = 240,
}: FlowDiagramProps) {
  const layout = useMemo(() => layoutFlows(links), [links]);
  const width = 520;
  const pad = 18;
  const usable = height - pad * 2;
  const scale = layout.total ? usable / layout.total : 0;

  const sourceY = new Map<string, number>();
  const targetY = new Map<string, number>();
  let sy = pad;
  let ty = pad;
  layout.sources.forEach((source) => {
    sourceY.set(source, sy);
    sy += (layout.sourceTotals.get(source) ?? 0) * scale;
  });
  layout.targets.forEach((target) => {
    targetY.set(target, ty);
    ty += (layout.targetTotals.get(target) ?? 0) * scale;
  });

  const sourceOffset = new Map(layout.sources.map((source) => [source, 0]));
  const targetOffset = new Map(layout.targets.map((target) => [target, 0]));

  return (
    <div className={cn("np-panel overflow-auto", className)}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-auto w-full min-w-[420px]"
        role="img"
        aria-label="Flow diagram"
      >
        {links.map((link, index) => {
          const thickness = Math.max(1, link.value * scale);
          const y1 =
            (sourceY.get(link.source) ?? pad) +
            (sourceOffset.get(link.source) ?? 0);
          const y2 =
            (targetY.get(link.target) ?? pad) +
            (targetOffset.get(link.target) ?? 0);
          sourceOffset.set(link.source, (sourceOffset.get(link.source) ?? 0) + thickness);
          targetOffset.set(link.target, (targetOffset.get(link.target) ?? 0) + thickness);
          return (
            <path
              key={`${link.source}-${link.target}-${index}`}
              d={`M 120 ${y1} C 260 ${y1}, 260 ${y2}, 400 ${y2}`}
              stroke="rgb(var(--np-accent))"
              strokeOpacity={0.35}
              strokeWidth={thickness}
              fill="none"
            >
              <title>{`${link.source} → ${link.target}: ${link.value}`}</title>
            </path>
          );
        })}
        {layout.sources.map((source) => {
          const y = sourceY.get(source) ?? pad;
          const h = Math.max(2, (layout.sourceTotals.get(source) ?? 0) * scale);
          return (
            <g key={source}>
              <rect x={8} y={y} width={8} height={h} rx={2} fill="rgb(var(--np-ok))" />
              <text x={22} y={y + h / 2} dominantBaseline="middle" className="fill-current text-[10px] text-text">
                {source}
              </text>
            </g>
          );
        })}
        {layout.targets.map((target) => {
          const y = targetY.get(target) ?? pad;
          const h = Math.max(2, (layout.targetTotals.get(target) ?? 0) * scale);
          return (
            <g key={target}>
              <rect x={504} y={y} width={8} height={h} rx={2} fill="rgb(var(--np-warn))" />
              <text
                x={498}
                y={y + h / 2}
                textAnchor="end"
                dominantBaseline="middle"
                className="fill-current text-[10px] text-text"
              >
                {target}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
