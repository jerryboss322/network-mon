import { Link } from "react-router-dom";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { statusToTone } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { Select } from "@/components/ui/Select";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { TopologyMap, type TopoLink } from "@/components/charts/TopologyMap";

interface GraphResponse {
  nodes: Array<{ id: string; label?: string; name?: string; status?: string; position?: { x: number; y: number } }>;
  links: Array<{ source: string; target: string; status?: string }>;
  stats: { node_count: number; link_count: number };
}

const STATUSES = ["up", "down", "degraded", "warning", "maintenance", "critical", "unknown"];

/** Topology explorer: the signature fiber map plus a filterable node inventory. */
export default function Topology() {
  const graph = useAsync<GraphResponse>(() => api.get("/topology/graph"), []);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const nodes = useMemo(
    () =>
      graph.data?.nodes.map((n, i) => ({
        id: n.id,
        label: n.label ?? n.name ?? n.id.slice(0, 6),
        x: n.position?.x ?? 0.15 + (i % 4) * 0.22,
        y: n.position?.y ?? 0.2 + Math.floor(i / 4) * 0.28,
        status: n.status,
      })) ?? [],
    [graph.data?.nodes],
  );
  const links: TopoLink[] = graph.data?.links ?? [];

  const filtered = useMemo(() => {
    if (!statusFilter) return nodes;
    return nodes.filter((n) => n.status === statusFilter);
  }, [nodes, statusFilter]);

  const counts: Record<string, number> = {};
  for (const n of nodes) counts[n.status ?? "unknown"] = (counts[n.status ?? "unknown"] ?? 0) + 1;

  const selected = nodes.find((n) => n.id === selectedId);

  return (
    <>
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-lg font-semibold text-text">Topology</h1>
            <p className="text-sm text-muted">
              Live topology map and node inventory across the estate.
            </p>
          </div>
          <div className="flex gap-2">
            {STATUSES.map((sev) => (
              <Button
                key={sev}
                variant={statusFilter === sev ? "primary" : "ghost"}
                size="sm"
                onClick={() => setStatusFilter(statusFilter === sev ? "" : sev)}
              >
                <Badge tone={statusToTone(sev)}>{sev.charAt(0).toUpperCase() + sev.slice(1)}</Badge>
              </Button>
            ))}
            <Button variant="secondary" size="sm" onClick={() => graph.reload()}>
              Refresh
            </Button>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-4">
          {["up", "down", "degraded", "warning"].map((sev) => (
            <div key={sev} className="np-panel p-4">
              <p className="np-label">{sev}</p>
              <p className="np-mono text-xl font-semibold">{counts[sev] ?? 0}</p>
            </div>
          ))}
          <div className="np-panel p-4">
            <p className="np-label">Total nodes</p>
            <p className="np-mono text-xl font-semibold">{nodes.length}</p>
          </div>
          <div className="np-panel p-4">
            <p className="np-label">Links</p>
            <p className="np-mono text-xl font-semibold">
              {graph.data?.stats.link_count ?? 0}
            </p>
          </div>
        </div>

        <div className="grid gap-4 lg:grid-cols-3">
          <Panel title="Network topology" subtitle="Gloss over fiber links" className="lg:col-span-2" padded={false} actions={
            <Link
              to="/topology"
              className="inline-flex h-8 items-center rounded-control px-3 text-xs text-muted transition hover:bg-raised/60 hover:text-text"
            >
              Open full view
            </Link>
          }>
            <div className="p-2">
              {graph.loading ? (
                <LoadingBlock rows={4} />
              ) : graph.error ? (
                <ErrorState message={graph.error} onRetry={graph.reload} />
              ) : (
                <TopologyMap nodes={filtered} links={links} height={420} />
              )}
            </div>
          </Panel>

          <div className="space-y-4">
            <Panel title="Node inventory" padded={false} actions={
              <Select
                options={["", ...STATUSES].map((s) => ({ value: s, label: s || "All statuses" }))}
                value={statusFilter || undefined}
                placeholder="Filter by status"
                onChange={setStatusFilter}
              />
            }>
              {graph.loading ? (
                <div className="p-4"><LoadingBlock rows={4} /></div>
              ) : graph.error ? (
                <ErrorState message={graph.error} onRetry={graph.reload} />
              ) : filtered.length === 0 ? (
                <EmptyState title="No nodes match" description="Clear the status filter to show all nodes." />
              ) : (
                <div className="np-scroll max-h-[460px] overflow-auto">
                  <table className="w-full text-sm divide-y divide-line/70">
                    <thead>
                      <tr className="bg-raised text-xs text-muted">
                        <th className="px-4 py-3 text-left">Node</th>
                        <th className="px-4 py-3 text-left">Status</th>
                        <th className="px-4 py-3 text-left">ID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {filtered.map((n) => (
                        <tr
                          key={n.id}
                          onClick={() => setSelectedId(n.id)}
                          className={selectedId === n.id ? "cursor-pointer bg-accent/10" : "cursor-pointer hover:bg-raised/50"}
                        >
                          <td className="px-4 py-2">{n.label}</td>
                          <td className="px-4 py-2"><Badge tone={statusToTone(n.status ?? "unknown")}>{String(n.status ?? "unknown").toUpperCase()}</Badge></td>
                          <td className="np-mono px-4 py-2 text-xs text-muted">{n.id.slice(0, 12)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            {selected && (
              <Panel title={`Node detail: ${selected.label}`}>
                <dl className="grid grid-cols-2 gap-2 text-sm">
                  <dt className="text-muted">ID</dt>
                  <dd className="np-mono">{selected.id}</dd>
                  <dt className="text-muted">Status</dt>
                  <dd><Badge tone={statusToTone(selected.status ?? "unknown")}>{selected.status ?? "unknown"}</Badge></dd>
                  <dt className="text-muted">Position</dt>
                  <dd className="np-mono">({selected.x.toFixed(2)}, {selected.y.toFixed(2)})</dd>
                </dl>
                <Button variant="ghost" size="sm" onClick={() => setSelectedId(null)}>
                  Clear selection
                </Button>
              </Panel>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
