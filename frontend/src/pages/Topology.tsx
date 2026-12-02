import { useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { ErrorState, LoadingBlock } from "@/components/ui/States";
import { TopologyMap, type TopoLink, type TopoNode } from "@/components/charts/TopologyMap";

interface GraphResponse {
  nodes: Array<{ id: string; label?: string; name?: string; status?: string; position?: { x: number; y: number } }>;
  links: Array<{ source: string; target: string; status?: string }>;
  stats: { node_count: number; link_count: number };
}

/** Topology explorer: the signature fiber map plus a node inventory table. */
export default function Topology() {
  const graph = useAsync<GraphResponse>(() => api.get("/topology/graph"), []);
  const [selected, setSelected] = useState<string | null>(null);

  const nodes: TopoNode[] =
    graph.data?.nodes.map((n, i) => ({
      id: n.id,
      label: n.label ?? n.name ?? n.id.slice(0, 6),
      x: n.position?.x ?? 0.15 + (i % 4) * 0.22,
      y: n.position?.y ?? 0.2 + Math.floor(i / 4) * 0.28,
      status: n.status,
    })) ?? [];
  const links: TopoLink[] = graph.data?.links ?? [];

  return (
    <>
      <Panel
        title="Network topology"
        subtitle={graph.data ? `${graph.data.stats.node_count} nodes · ${graph.data.stats.link_count} links` : undefined}
        padded={false}
      >
        <div className="p-2">
          {graph.loading ? (
            <LoadingBlock rows={5} />
          ) : graph.error ? (
            <ErrorState message={graph.error} onRetry={graph.reload} />
          ) : (
            <TopologyMap nodes={nodes} links={links} height={380} />
          )}
        </div>
      </Panel>

      <Panel title="Nodes" padded={false}>
        {graph.loading ? (
          <div className="p-4"><LoadingBlock rows={4} /></div>
        ) : graph.error ? (
          <ErrorState message={graph.error} onRetry={graph.reload} />
        ) : (
          <div className="np-scroll max-h-[420px] overflow-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 bg-surface/95 text-left text-xs text-muted">
                <tr className="border-b border-line">
                  <th className="px-4 py-2 font-medium">Node</th>
                  <th className="px-4 py-2 font-medium">Status</th>
                  <th className="px-4 py-2 font-medium">ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {graph.data?.nodes.map((n) => (
                  <tr
                    key={n.id}
                    onClick={() => setSelected(n.id)}
                    className={selected === n.id ? "cursor-pointer bg-accent/10" : "cursor-pointer hover:bg-raised/50"}
                  >
                    <td className="px-4 py-2">{n.label ?? n.name ?? n.id.slice(0, 8)}</td>
                    <td className="px-4 py-2"><Badge status={n.status}>{n.status ?? "unknown"}</Badge></td>
                    <td className="np-mono px-4 py-2 text-xs text-muted">{n.id.slice(0, 12)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}