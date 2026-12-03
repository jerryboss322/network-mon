import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatRelativeTime } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";

interface AlertItem {
  id: string;
  title?: string;
  name?: string;
  severity?: string;
  status?: string;
  created_at?: string;
  source?: string;
}

/** Alert feed with severity/status triage. */
export default function Alerting() {
  const alerts = useAsync<AlertItem[]>(
    () => api.get("/alerting/alerts", { page_size: 50 }) as Promise<AlertItem[]>,
    [],
  );

  const counts = (alerts.data ?? []).reduce<Record<string, number>>((acc, a) => {
    const key = a.severity ?? "info";
    acc[key] = (acc[key] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {["critical", "high", "warning", "info"].map((sev) => (
          <div key={sev} className="np-panel p-4">
            <p className="np-label">{sev}</p>
            <p className="np-mono text-xl font-semibold">{counts[sev] ?? 0}</p>
          </div>
        ))}
      </div>

      <Panel title="Active alerts" subtitle={`${alerts.data?.length ?? 0} shown`} padded={false}>
        {alerts.loading ? (
          <div className="p-4"><LoadingBlock rows={6} /></div>
        ) : alerts.error ? (
          <ErrorState message={alerts.error} onRetry={alerts.reload} />
        ) : !alerts.data?.length ? (
          <EmptyState title="No alerts" description="The network is quiet. New alerts will appear here." />
        ) : (
          <ul className="divide-y divide-line/60">
            {alerts.data.map((a) => (
              <li key={a.id} className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0">
                  <p className="truncate text-sm">{a.title ?? a.name ?? a.id.slice(0, 8)}</p>
                  <p className="text-xs text-muted">
                    {a.source ? `${a.source} · ` : ""}
                    {formatRelativeTime(a.created_at)}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Badge status={a.severity}>{a.severity ?? "info"}</Badge>
                  <Badge status={a.status}>{a.status ?? "active"}</Badge>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}