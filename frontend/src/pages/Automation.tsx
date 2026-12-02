import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Gauge } from "@/components/charts/Charts";

interface Posture {
  compliance_pct: number | null;
  total_devices: number;
  compliant_devices: number;
  non_compliant_devices: number;
  policies: Array<{ id: string; name: string; framework: string }>;
}

interface Playbook {
  id: string;
  name: string;
  trigger_type: string;
  step_count: number;
  enabled: boolean;
}

/** Automation overview: compliance posture, playbooks, and recent snapshots. */
export default function Automation() {
  const posture = useAsync<Posture>(() => api.get("/automation/compliance/posture") as Promise<Posture>, []);
  const playbooks = useAsync<Playbook[]>(
    () => api.get("/automation/playbooks", { page_size: 20 }) as Promise<Playbook[]>,
    [],
  );

  return (
    <>
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Compliance posture">
          {posture.loading ? (
            <LoadingBlock rows={2} />
          ) : posture.error ? (
            <ErrorState message={posture.error} onRetry={posture.reload} />
          ) : (
            <div className="flex flex-col items-center gap-3">
              <Gauge
                value={posture.data?.compliance_pct ?? null}
                tone={
                  (posture.data?.compliance_pct ?? 0) >= 95
                    ? "ok"
                    : (posture.data?.compliance_pct ?? 0) >= 80
                      ? "warn"
                      : "crit"
                }
                label="fleet compliance"
              />
              <div className="flex gap-4 text-center text-xs text-muted">
                <div>
                  <p className="np-mono text-base text-ok">{posture.data?.compliant_devices ?? 0}</p>
                  compliant
                </div>
                <div>
                  <p className="np-mono text-base text-crit">{posture.data?.non_compliant_devices ?? 0}</p>
                  non-compliant
                </div>
              </div>
            </div>
          )}
        </Panel>

        <Panel title="Policies" className="lg:col-span-2" padded={false}>
          {posture.loading ? (
            <div className="p-4"><LoadingBlock rows={3} /></div>
          ) : !posture.data?.policies.length ? (
            <EmptyState title="No policies" description="Create a compliance policy to start auditing." />
          ) : (
            <ul className="divide-y divide-line/60">
              {posture.data.policies.map((p) => (
                <li key={p.id} className="flex items-center justify-between px-4 py-2.5">
                  <span className="truncate text-sm">{p.name}</span>
                  <Badge tone="info">{p.framework}</Badge>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel title="Playbooks" subtitle={`${playbooks.data?.length ?? 0} defined`} padded={false}>
        {playbooks.loading ? (
          <div className="p-4"><LoadingBlock rows={4} /></div>
        ) : playbooks.error ? (
          <ErrorState message={playbooks.error} onRetry={playbooks.reload} />
        ) : !playbooks.data?.length ? (
          <EmptyState title="No playbooks" description="Define a remediation playbook to automate response." />
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className="px-4 py-2 font-medium">Name</th>
                <th className="px-4 py-2 font-medium">Trigger</th>
                <th className="px-4 py-2 font-medium">Steps</th>
                <th className="px-4 py-2 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {playbooks.data.map((p) => (
                <tr key={p.id} className="hover:bg-raised/50">
                  <td className="px-4 py-2">{p.name}</td>
                  <td className="px-4 py-2"><Badge tone="info">{p.trigger_type}</Badge></td>
                  <td className="np-mono px-4 py-2">{p.step_count}</td>
                  <td className="px-4 py-2">
                    <Badge tone={p.enabled ? "ok" : "muted"}>{p.enabled ? "enabled" : "disabled"}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}