import { useCallback, useMemo, useState } from "react";
import { Play, Gauge as LucideGauge } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { Modal } from "@/components/ui/Modal";
import { FormField } from "@/components/ui/FormField";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Badge } from "@/components/ui/StatusDot";
import { Gauge } from "@/components/charts/Charts";

interface Posture {
  compliance_pct: number | null;
  total_devices: number;
  compliant_devices: number;
  non_compliant_devices: number;
  policies: Array<{ id: string; name: string; framework: string }>;
}

interface PolicyItem {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  framework?: string | null;
  is_enabled: boolean;
  avg_score_pct?: number | null;
  last_evaluated_at?: string | null;
}

interface PlaybookItem {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  trigger_type: string;
  is_enabled: boolean;
  run_count: number;
  last_run_status?: string | null;
}

interface RunItem {
  id: string;
  playbook_id: string;
  status: string;
  started_at: string;
  devices: number;
}


/** Automation hub: compliance posture, policies, playbooks, and run history. */
export default function Automation() {
  const toast = useToast();
  const [openExecute, setOpenExecute] = useState(false);
  const [executing, setExecuting] = useState<PlaybookItem | null>(null);

  const posture = useAsync<Posture>(
    () => api.get<Posture>("/automation/compliance/posture") as Promise<Posture>,
    [],
  );
  const policies = useAsync<PolicyItem[]>(
    () => api.get<PolicyItem[]>("/automation/compliance/policies"),
    [],
  );
  const playbooks = useAsync<PlaybookItem[]>(
    () => api.get<PlaybookItem[]>("/automation/playbooks"),
    [],
  );
  const runs: { data: RunItem[]; loading: boolean; error: string | null; reload: () => void } = {
    data: [],
    loading: false,
    error: null,
    reload: () => {},
  };

  const complianceTone = (posture.data?.compliance_pct ?? 0) >= 95 ? "ok" : (posture.data?.compliance_pct ?? 0) >= 80 ? "warn" : "crit";

  const handleExecute = useCallback(async () => {
    if (!executing) return;
    try {
      await api.post(`/automation/playbooks/${executing.id}/execute`);
      setOpenExecute(false);
      setExecuting(null);
      toast.success(`Playbook "${executing.name}" executed`);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Execute failed.");
    }
  }, [executing, toast]);

  const policyColumns: Column[] = useMemo(
    () => [
      {
        key: "name",
        label: "Policy",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{String(value)}</span>,
      },
      {
        key: "framework",
        label: "Framework",
        sortable: true,
        render: (value: unknown) => <Badge tone="info">{String(value ?? "—")}</Badge>,
      },
      {
        key: "avg_score_pct",
        label: "Score",
        sortable: true,
        render: (value: unknown) => (value == null ? <span className="text-xs text-muted">—</span> : <span className="np-mono text-sm">{Number(value).toFixed(0)}%</span>),
      },
      {
        key: "is_enabled",
        label: "State",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={value ? "ok" : "muted"}>{value ? "enabled" : "disabled"}</Badge>
        ),
      },
    ],
    [],
  );

  const playbookColumns: Column[] = useMemo(
    () => [
      {
        key: "name",
        label: "Playbook",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{String(value)}</span>,
      },
      {
        key: "trigger_type",
        label: "Trigger",
        sortable: true,
        render: (value: unknown) => <Badge tone="muted">{String(value).charAt(0).toUpperCase() + String(value).slice(1)}</Badge>,
      },
      {
        key: "run_count",
        label: "Runs",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{Number(value)}</span>,
      },
      {
        key: "last_run_status",
        label: "Last status",
        sortable: true,
        render: (value: unknown) => (
          value == null ? <span className="text-xs text-muted">—</span> : <Badge tone="info">{String(value)}</Badge>
        ),
      },
      {
        key: "actions",
        label: "",
        render: (_value: unknown, row: Record<string, unknown>) => (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setExecuting(row as unknown as PlaybookItem);
              setOpenExecute(true);
            }}
          >
            <Play size={14} /> Execute
          </Button>
        ),
      },
    ],
    [],
  );

  return (
    <ToastProvider>
      <>
        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-semibold text-text">Automation</h1>
              <p className="text-sm text-muted">
                Compliance policies, remediation playbooks, and execution history.
              </p>
            </div>
            <Button variant="secondary" size="sm" onClick={() => posture.reload()}>
              <LucideGauge size={14} /> Refresh
            </Button>
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            <div className="np-panel p-4">
              <p className="np-label">Fleet compliance</p>
              <p className="np-mono text-xl font-semibold">
                {posture.data?.compliance_pct == null ? "—" : posture.data.compliance_pct.toFixed(0)}%
              </p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Compliant</p>
              <p className="np-mono text-xl font-semibold">{posture.data?.compliant_devices ?? 0}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Non-compliant</p>
              <p className="np-mono text-xl font-semibold">{posture.data?.non_compliant_devices ?? 0}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Policies</p>
              <p className="np-mono text-xl font-semibold">{posture.data?.policies.length ?? 0}</p>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Compliance posture" className="lg:col-span-2" padded={false}>
              <div className="p-4">
                {posture.loading ? (
                  <div className="flex flex-col items-center gap-2"><LoadingBlock rows={2} /></div>
                ) : posture.error ? (
                  <ErrorState message={posture.error} onRetry={posture.reload} />
                ) : (
                  <div className="flex flex-col items-center gap-3">
                    <Gauge
                      value={posture.data?.compliance_pct ?? null}
                      tone={complianceTone}
                      label={posture.data?.compliance_pct == null ? "—" : `${posture.data.compliance_pct.toFixed(0)}%`}
                    />
                    <div className="flex gap-4 text-xs text-muted">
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
              </div>
            </Panel>

            <Panel title="Policies" padded={false}>
              {policies.loading ? (
                <div className="p-4"><LoadingBlock rows={4} /></div>
              ) : policies.error ? (
                <ErrorState message={policies.error} onRetry={policies.reload} />
              ) : policies.data?.length === 0 ? (
                <EmptyState title="No policies" description="Create a compliance policy to start auditing." />
              ) : (
                <div className="np-scroll max-h-[320px] overflow-auto">
                  <DataTable columns={policyColumns} data={policies.data as unknown as Record<string, unknown>[]} pageSize={12} />
                </div>
              )}
            </Panel>

            <Panel title="Playbooks" padded={false}>
              {playbooks.loading ? (
                <div className="p-4"><LoadingBlock rows={4} /></div>
              ) : playbooks.error ? (
                <ErrorState message={playbooks.error} onRetry={playbooks.reload} />
              ) : playbooks.data?.length === 0 ? (
                <EmptyState title="No playbooks" description="Define a remediation playbook to automate response." />
              ) : (
                <div className="np-scroll max-h-[320px] overflow-auto">
                  <DataTable columns={playbookColumns} data={playbooks.data as unknown as Record<string, unknown>[]} pageSize={12} />
                </div>
              )}
            </Panel>
          </div>

          <Panel title="Recent runs" padded={false}>
            {runs.loading ? (
              <div className="p-4"><LoadingBlock rows={4} /></div>
            ) : runs.error ? (
              <ErrorState message={runs.error} onRetry={runs.reload} />
            ) : runs.data?.length === 0 ? (
              <EmptyState title="No runs" description="Execute a playbook to see run history here." />
            ) : (
              <div className="np-scroll max-h-[320px] overflow-auto">
                <table className="w-full text-sm divide-y divide-line/70">
                  <thead>
                    <tr className="bg-raised text-xs text-muted">
                      <th className="px-4 py-3 text-left">Playbook</th>
                      <th className="px-4 py-3 text-left">Status</th>
                      <th className="px-4 py-3 text-left">Devices</th>
                      <th className="px-4 py-3 text-left">Started</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {runs.data.map((r) => (
                      <tr key={r.id} className="hover:bg-raised/50">
                        <td className="np-mono px-4 py-2 text-xs">{r.playbook_id.slice(0, 8)}</td>
                        <td className="px-4 py-2"><Badge tone={r.status === "success" ? "ok" : "warn"}>{r.status}</Badge></td>
                        <td className="np-mono px-4 py-2">{r.devices}</td>
                        <td className="np-mono px-4 py-2 text-xs">{r.started_at.slice(0, 16)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Modal
            open={openExecute}
            onClose={() => setOpenExecute(false)}
            title="Execute playbook"
            description={executing ? `Run "${executing.name}" against selected targets.` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenExecute(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleExecute} loading={runs.loading}>
                  Execute
                </Button>
              </>
            }
          >
            <div className="space-y-3">
              <FormField label="Playbook" value={executing?.name ?? "—"} disabled />
              <FormField label="Dry run" type="checkbox" checked={true} onChange={() => {}} />
              <FormField label="Require approval" type="checkbox" checked={false} onChange={() => {}} />
            </div>
          </Modal>
          </div>
        </>
    </ToastProvider>
  );
}
