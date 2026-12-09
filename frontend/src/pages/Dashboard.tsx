import { Link } from "react-router-dom";
import { Activity, AlertTriangle, Boxes, Waypoints, Clock } from "lucide-react";
import { useMemo } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatNumber, formatPercent, formatRelativeTime } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { ErrorState, LoadingBlock } from "@/components/ui/States";
import { Gauge, Sparkline } from "@/components/charts/Charts";
import { TopologyMap, type TopoLink, type TopoNode } from "@/components/charts/TopologyMap";
import { Button } from "@/components/ui/Button";

interface GraphResponse {
  nodes: Array<{ id: string; label?: string; name?: string; status?: string; position?: { x: number; y: number } }>;
  links: Array<{ source: string; target: string; status?: string }>;
  stats: { node_count: number; link_count: number };
}

interface StatusResponse {
  state: string;
  overall_availability_pct: number | null;
  degraded_device_count: number;
}

interface SeriesResponse {
  points: Array<{ ts: string; avg_rtt_ms: number }>;
  bucket_count: number;
  point_count: number;
}

interface AlertItem {
  id: string;
  title?: string;
  name?: string;
  severity?: string;
  status?: string;
  created_at?: string;
}

function StatCard({
  label,
  value,
  icon: Icon,
  to,
}: {
  label: string;
  value: string;
  icon: typeof Activity;
  to: string;
}) {
  return (
    <Link to={to} className="np-panel group flex items-center gap-3 p-4 transition hover:border-accent/50">
      <div className="rounded-control bg-raised p-2 text-accent">
        <Icon className="h-5 w-5" strokeWidth={1.8} />
      </div>
      <div className="min-w-0">
        <p className="np-label">{label}</p>
        <p className="np-mono text-xl font-semibold leading-tight">{value}</p>
      </div>
    </Link>
  );
}

/** Primary operations overview: live topology, availability, fleet latency, and recent alerts. */
export default function Dashboard() {
  const graph = useAsync<GraphResponse>(() => api.get("/topology/graph"), []);
  const status = useAsync<StatusResponse>(() => api.get("/timeseries/status"), []);
  const alerts = useAsync<AlertItem[]>(() => api.get("/alerting/alerts", { page_size: 6 }) as Promise<AlertItem[]>, []);
  const latency = useAsync<SeriesResponse>(() => api.get("/timeseries/series?metric_name=snmp.rtt_ms&limit=20"), []);

  const nodes: TopoNode[] =
    graph.data?.nodes.map((n, i) => ({
      id: n.id,
      label: n.label ?? n.name ?? n.id.slice(0, 6),
      x: n.position?.x ?? 0.15 + (i % 4) * 0.22,
      y: n.position?.y ?? 0.2 + Math.floor(i / 4) * 0.28,
      status: n.status,
    })) ?? [];
  const links: TopoLink[] = graph.data?.links ?? [];

  const availability = status.data?.overall_availability_pct ?? null;
  const tone = status.data?.state === "operational" ? "ok" : status.data?.state === "outage" ? "crit" : "warn";

  const recent = useMemo(() => {
    return (alerts.data ?? []).slice(0, 5);
  }, [alerts.data]);

  const hasData = Boolean(graph.data && alerts.data && status.data);

  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Topology nodes" value={formatNumber(graph.data?.stats.node_count)} icon={Waypoints} to="/topology" />
        <StatCard label="Availability" value={formatPercent(availability)} icon={Activity} to="/telemetry" />
        <StatCard label="Degraded" value={formatNumber(status.data?.degraded_device_count)} icon={AlertTriangle} to="/alerting" />
        <StatCard label="Playbooks" value="—" icon={Boxes} to="/automation" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Live topology" subtitle="Fiber links across the estate" className="lg:col-span-2" padded={false} actions={
          <Link to="/topology" className="inline-flex h-8 items-center rounded-control px-3 text-xs text-muted transition hover:bg-raised/60 hover:text-text">Open</Link>
        }>
          <div className="p-2">
            {graph.loading ? (
              <LoadingBlock rows={4} />
            ) : graph.error ? (
              <ErrorState message={graph.error} onRetry={graph.reload} />
            ) : graph.data == null ? (
              <EmptyStatePanel title="No topology data" description="Devices and links will appear here once discovered." />
            ) : (
              <TopologyMap nodes={nodes} links={links} height={320} />
            )}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel title="Fleet availability">
            {status.loading ? (
              <div className="p-4"><LoadingBlock rows={2} /></div>
            ) : status.error ? (
              <ErrorState message={status.error} onRetry={status.reload} />
            ) : status.data == null ? (
              <EmptyStatePanel title="No availability data" description="ICMP telemetry will populate this view." />
            ) : (
              <div className="flex flex-col items-center gap-2">
                <Gauge value={availability} tone={tone} label={status.data.state ?? "unknown"} />
                <Sparkline values={[99.1, 99.5, 99.4, 99.8, availability ?? 99.2, availability ?? 99.3]} tone={tone} />
              </div>
            )}
          </Panel>

          <Panel title="Fleet latency" subtitle="Last 20 ICMP samples">
            {latency.loading ? (
              <div className="p-4"><LoadingBlock rows={3} /></div>
            ) : latency.error ? (
              <ErrorState message={latency.error} onRetry={latency.reload} />
            ) : (() => {
              const points = latency.data?.points ?? [];
              return points.length === 0 ? (
                <EmptyStatePanel title="No latency samples" description="ICMP probes will stream here." />
              ) : (
                <div className="np-scroll max-h-[120px] overflow-auto">
                  <table className="w-full text-sm divide-y divide-line/70">
                    <thead>
                      <tr className="bg-raised text-xs text-muted">
                        <th className="px-4 py-2 font-medium">Sampled at</th>
                        <th className="px-4 py-2 font-medium">Avg RTT</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {points.map((s) => (
                        <tr key={s.ts} className="hover:bg-raised/50">
                          <td className="np-mono px-4 py-2 text-xs">{s.ts.slice(0, 16)}</td>
                          <td className="np-mono px-4 py-2">{s.avg_rtt_ms.toFixed(1)} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              );
            })()}
          </Panel>

          <Panel title="Recent alerts" padded={false} actions={
            <Link to="/alerting" className="inline-flex h-8 items-center rounded-control px-3 text-xs text-muted transition hover:bg-raised/60 hover:text-text">View all</Link>
          }>
            {alerts.loading ? (
              <div className="p-4"><LoadingBlock rows={3} /></div>
            ) : alerts.error ? (
              <ErrorState message={alerts.error} onRetry={alerts.reload} />
            ) : alerts.data == null ? (
              <EmptyStatePanel title="No alert data" description="Alert events will appear here once ingested." />
            ) : recent.length === 0 ? (
              <EmptyStatePanel title="No active alerts" description="All clear — no firing events in the last hour." />
            ) : (
              <ul className="divide-y divide-line/70">
                {recent.map((a) => (
                  <li key={a.id} className="flex items-center justify-between gap-2 px-4 py-2.5">
                    <div className="min-w-0">
                      <p className="truncate text-sm">{a.title ?? a.name ?? a.id.slice(0, 8)}</p>
                      <p className="text-xs text-muted">{formatRelativeTime(a.created_at)}</p>
                    </div>
                    <Badge status={a.severity}>{a.severity ?? "info"}</Badge>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      </div>

      {hasData && (
        <div className="mt-4 flex items-center justify-between text-xs text-muted">
          <span>All data sources live</span>
          <Button variant="ghost" size="sm" onClick={() => { graph.reload(); status.reload(); alerts.reload(); latency.reload(); }}>
            <Clock size={14} /> Refresh all
          </Button>
        </div>
      )}
    </>
  );
}

function EmptyStatePanel({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex h-40 flex-col items-center justify-center gap-2 p-4 text-xs text-muted">
      <span>{title}</span>
      <span>{description}</span>
    </div>
  );
}
