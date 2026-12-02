import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatDateTime } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";

interface Schedule {
  id: string;
  name: string;
  report_type: string;
  output_format: string;
  cron_expression: string;
  enabled: boolean;
}

interface Report {
  id: string;
  name: string;
  report_format: string;
  status: string;
  size_bytes: number;
  created_at: string;
}

/** Reports: recurring schedules and generated artifacts. */
export default function Reports() {
  const schedules = useAsync<Schedule[]>(
    () => api.get("/automation/reports/schedules", { page_size: 20 }) as Promise<Schedule[]>,
    [],
  );
  const reports = useAsync<Report[]>(
    () => api.get("/automation/reports", { limit: 20 }) as Promise<Report[]>,
    [],
  );

  return (
    <>
      <Panel title="Schedules" subtitle={`${schedules.data?.length ?? 0} recurring`} padded={false}>
        {schedules.loading ? (
          <div className="p-4"><LoadingBlock rows={3} /></div>
        ) : schedules.error ? (
          <ErrorState message={schedules.error} onRetry={schedules.reload} />
        ) : !schedules.data?.length ? (
          <EmptyState title="No schedules" description="Create a recurring report to deliver regular summaries." />
        ) : (
          <ul className="divide-y divide-line/60">
            {schedules.data.map((s) => (
              <li key={s.id} className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0">
                  <p className="truncate text-sm">{s.name}</p>
                  <p className="np-mono text-xs text-muted">{s.cron_expression}</p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Badge tone="info">{s.report_type}</Badge>
                  <Badge tone={s.enabled ? "ok" : "muted"}>{s.enabled ? "active" : "paused"}</Badge>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel title="Generated reports" subtitle={`${reports.data?.length ?? 0} artifacts`} padded={false}>
        {reports.loading ? (
          <div className="p-4"><LoadingBlock rows={4} /></div>
        ) : reports.error ? (
          <ErrorState message={reports.error} onRetry={reports.reload} />
        ) : !reports.data?.length ? (
          <EmptyState title="No reports yet" description="Generate a report to populate this list." />
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className="px-4 py-2 font-medium">Name</th>
                <th className="px-4 py-2 font-medium">Format</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {reports.data.map((r) => (
                <tr key={r.id} className="hover:bg-raised/50">
                  <td className="px-4 py-2">{r.name}</td>
                  <td className="px-4 py-2"><Badge tone="info">{r.report_format}</Badge></td>
                  <td className="px-4 py-2"><Badge status={r.status}>{r.status}</Badge></td>
                  <td className="px-4 py-2 text-xs text-muted">{formatDateTime(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}