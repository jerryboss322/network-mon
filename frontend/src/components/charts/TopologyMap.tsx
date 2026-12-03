import { useMemo } from "react";
import { cn } from "@/lib/cn";
import { statusToTone } from "@/lib/format";

export interface TopoNode {
  id: string;
  label: string;
  x: number;
  y: number;
  status?: string | null;
}

export interface TopoLink {
  source: string;
  target: string;
  status?: string | null;
}

const toneStroke: Record<string, string> = {
  ok: "rgb(var(--np-ok))",
  warn: "rgb(var(--np-warn))",
  crit: "rgb(var(--np-crit))",
  info: "rgb(var(--np-info))",
  muted: "rgb(var(--np-muted))",
};

const toneFill: Record<string, string> = {
  ok: "rgb(var(--np-ok))",
  warn: "rgb(var(--np-warn))",
  crit: "rgb(var(--np-crit))",
  info: "rgb(var(--np-info))",
  muted: "rgb(var(--np-muted))",
};

/**
 * Signature element: a live topology mini-map drawn as glowing fiber links on a
 * graticule. This is the one visual that could only belong to a network console.
 */
export function TopologyMap({
  nodes,
  links,
  height = 320,
  className,
}: {
  nodes: TopoNode[];
  links: TopoLink[];
  height?: number;
  className?: string;
}) {
  const width = 800;
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  if (!nodes.length) {
    return (
      <div
        className={cn("flex items-center justify-center text-xs text-muted", className)}
        style={{ height }}
      >
        No topology nodes
      </div>
    );
  }

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className={cn("w-full", className)}
      style={{ height }}
      role="img"
      aria-label="Network topology map"
    >
      <defs>
        <pattern id="np-grid" width="32" height="32" patternUnits="userSpaceOnUse">
          <path d="M32 0H0V32" fill="none" stroke="rgb(var(--np-line))" strokeWidth="0.5" />
        </pattern>
        <filter id="np-glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
      <rect width={width} height={height} fill="url(#np-grid)" opacity={0.5} />

      {links.map((link, i) => {
        const a = byId.get(link.source);
        const b = byId.get(link.target);
        if (!a || !b) return null;
        const tone = statusToTone(link.status ?? "ok");
        return (
          <line
            key={`${link.source}-${link.target}-${i}`}
            x1={a.x * width}
            y1={a.y * height}
            x2={b.x * width}
            y2={b.y * height}
            stroke={toneStroke[tone]}
            strokeWidth={1.5}
            strokeOpacity={0.7}
            filter="url(#np-glow)"
          />
        );
      })}

      {nodes.map((node) => {
        const tone = statusToTone(node.status ?? "ok");
        return (
          <g key={node.id} transform={`translate(${node.x * width}, ${node.y * height})`}>
            <circle r={7} fill={toneFill[tone]} filter="url(#np-glow)" />
            <circle r={7} fill="none" stroke="rgb(var(--np-bg))" strokeWidth={1.5} />
            <text
              x={12}
              y={4}
              fontSize={11}
              fill="rgb(var(--np-text))"
              className="np-mono"
              style={{ paintOrder: "stroke" }}
              stroke="rgb(var(--np-bg))"
              strokeWidth={3}
            >
              {node.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}