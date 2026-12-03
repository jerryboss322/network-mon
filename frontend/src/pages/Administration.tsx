import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { ErrorState, LoadingBlock } from "@/components/ui/States";

interface MetaResponse {
  api_version?: string;
  total_routes?: number;
  modules?: Array<{ module: string; tag: string; route_count: number }>;
  [key: string]: unknown;
}

/** Administration: platform metadata and registered API modules. */
export default function Administration() {
  const meta = useAsync<MetaResponse>(() => api.get("/meta") as Promise<MetaResponse>, []);

  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="np-panel p-4">
          <p className="np-label">API version</p>
          <p className="np-mono text-xl font-semibold">{meta.data?.api_version ?? "—"}</p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">Total routes</p>
          <p className="np-mono text-xl font-semibold">{meta.data?.total_routes ?? "—"}</p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">Modules</p>
          <p className="np-mono text-xl font-semibold">{meta.data?.modules?.length ?? "—"}</p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">Environment</p>
          <p className="text-xl font-semibold">Production</p>
        </div>
      </div>

      <Panel title="Registered modules" padded={false}>
        {meta.loading ? (
          <div className="p-4"><LoadingBlock rows={6} /></div>
        ) : meta.error ? (
          <ErrorState message={meta.error} onRetry={meta.reload} />
        ) : (
          <ul className="divide-y divide-line/60">
            {meta.data?.modules?.map((m) => (
              <li key={m.module} className="flex items-center justify-between px-4 py-2.5">
                <div className="min-w-0">
                  <p className="truncate text-sm">{m.tag}</p>
                  <p className="np-mono text-xs text-muted">{m.module}</p>
                </div>
                <Badge tone="info">{m.route_count} routes</Badge>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}