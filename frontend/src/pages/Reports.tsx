import { useCallback, useMemo, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatDateTime } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { Select } from "@/components/ui/Select";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";

interface Template {
  key: string;
  name: string;
  description?: string | null;
}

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

const FORMATS = ["csv", "json"] as const;

/** Reports: template library, on-demand rendering, scheduled jobs, and generated artifacts. */
export default function Reports() {
  const toast = useToast();
  const [templateKey, setTemplateKey] = useState<string>("");
  const [format, setFormat] = useState("csv");
  const [rows, setRows] = useState("");
  const [rendering, setRendering] = useState(false);
  const [rendered, setRendered] = useState<string | null>(null);

  const templates = useAsync<Template[]>(() => api.get("/api/v1/reports/templates"), []);
  const schedules = useAsync<Schedule[]>(
    () => api.get("/automation/reports/schedules", { page_size: 20 }) as Promise<Schedule[]>,
    [],
  );
  const reports = useAsync<Report[]>(
    () => api.get("/automation/reports", { limit: 20 }) as Promise<Report[]>,
    [],
  );

  const handleRender = useCallback(async () => {
    if (!templateKey) return;
    setRendering(true);
    setRendered(null);
    try {
      const resp = (await api.post("/api/v1/reports/render", {
        name: `report-${Date.now()}`,
        template_key: templateKey,
        format,
        rows: rows ? rows.split("\n").map((r) => r.split(",")) : [],
      })) as { data?: string };
      setRendered(typeof resp === "string" ? resp : (resp.data ?? null));
      toast.success("Report rendered");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Render failed.");
    } finally {
      setRendering(false);
    }
  }, [templateKey, format, rows, toast]);

  const scheduleColumns: Column[] = useMemo(
    () => [
      { key: "name", label: "Schedule", render: (v: unknown) => <span className="np-mono text-sm">{String(v)}</span> },
      { key: "report_type", label: "Type", render: (v: unknown) => <Badge tone="info">{String(v)}</Badge> },
      {
        key: "output_format",
        label: "Format",
        render: (v: unknown) => <Badge tone="muted">{String(v)}</Badge>,
      },
      { key: "cron_expression", label: "Cron", render: (v: unknown) => <span className="np-mono text-xs">{String(v)}</span> },
      {
        key: "enabled",
        label: "State",
        render: (v: unknown) => (
          <Badge tone={v ? "ok" : "muted"}>{v ? "active" : "paused"}</Badge>
        ),
      },
    ],
    [],
  );

  const reportColumns: Column[] = useMemo(
    () => [
      { key: "name", label: "Report", render: (v: unknown) => <span className="np-mono text-sm">{String(v)}</span> },
      { key: "report_format", label: "Format", render: (v: unknown) => <Badge tone="info">{String(v)}</Badge> },
      { key: "status", label: "Status", render: (v: unknown) => <Badge tone="ok">{String(v)}</Badge> },
      { key: "size_bytes", label: "Size", render: (v: unknown) => <span className="np-mono text-xs">{String(v)} B</span> },
      {
        key: "created_at",
        label: "Created",
        render: (v: unknown) => <span className="np-mono text-xs text-muted">{formatDateTime(String(v))}</span>,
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
              <h1 className="text-lg font-semibold text-text">Reports</h1>
              <p className="text-sm text-muted">
                Render on-demand reports from templates and review scheduled jobs and generated artifacts.
              </p>
            </div>
          </div>

          {/* Render form */}
          <Panel title="Run a report" padded={false}>
            <div className="grid gap-4 sm:grid-cols-4">
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium text-muted">Template</label>
                <Select
                  options={(templates.data ?? []).map((t) => ({ value: t.key, label: t.name }))}
                  value={templateKey || undefined}
                  placeholder="Select template…"
                  onChange={(v) => setTemplateKey(v ?? "")}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium text-muted">Format</label>
                <Select
                  options={FORMATS.map((f) => ({ value: f, label: f.toUpperCase() }))}
                  value={format}
                  onChange={(v) => setFormat(v)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium text-muted">Rows (CSV)</label>
                <textarea
                  value={rows}
                  onChange={(e) => setRows(e.target.value)}
                  rows={4}
                  placeholder="col1,col2\na,b"
                  className="h-24 w-full rounded-control border border-line bg-bg/60 px-3 text-sm text-text focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40"
                />
              </div>
              <div className="flex items-end">
                <Button variant="primary" onClick={handleRender} loading={rendering} disabled={!templateKey}>
                  {rendering ? "Rendering…" : "Render report"}
                </Button>
              </div>
            </div>
            {rendered !== null && (
              <div className="mt-4 np-scroll max-h-[200px] overflow-auto border border-line rounded-control bg-raised p-3 text-xs np-mono">
                {typeof rendered === "string" ? rendered : JSON.stringify(rendered, null, 2)}
              </div>
            )}
          </Panel>

          {/* Schedules */}
          <Panel title="Schedules" subtitle={`${schedules.data?.length ?? 0} recurring`} padded={false}>
            {schedules.loading ? (
              <div className="p-4"><LoadingBlock rows={3} /></div>
            ) : schedules.error ? (
              <ErrorState message={schedules.error} onRetry={schedules.reload} />
            ) : !schedules.data?.length ? (
              <EmptyState title="No schedules" description="Create a recurring report to deliver regular summaries." />
            ) : (
              <div className="np-scroll max-h-[240px] overflow-auto">
                <DataTable columns={scheduleColumns} data={schedules.data as unknown as Record<string, unknown>[]} pageSize={10} />
              </div>
            )}
          </Panel>

          {/* Generated reports */}
          <Panel title="Generated reports" subtitle={`${reports.data?.length ?? 0} artifacts`} padded={false}>
            {reports.loading ? (
              <div className="p-4"><LoadingBlock rows={4} /></div>
            ) : reports.error ? (
              <ErrorState message={reports.error} onRetry={reports.reload} />
            ) : !reports.data?.length ? (
              <EmptyState title="No reports yet" description="Generate a report to populate this list." />
            ) : (
              <div className="np-scroll max-h-[240px] overflow-auto">
                <DataTable columns={reportColumns} data={reports.data as unknown as Record<string, unknown>[]} pageSize={10} />
              </div>
            )}
          </Panel>
        </div>
      </>
    </ToastProvider>
  );
}
