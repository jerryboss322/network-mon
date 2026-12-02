import { useMemo, useState } from "react";
import { Download, FileText, RefreshCw, Trash2 } from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {formatRelativeTime} from "@/lib/format";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Tabs} from "@/components/ui/Tabs";
import {DataTable, type Column} from "@/components/ui/DataTable";
import {FormField} from "@/components/ui/FormField";
import {Select} from "@/components/ui/Select";
import {useToast} from "@/components/ui/Toast";
import {EmptyState, ErrorState, LoadingBlock} from "@/components/ui/States";

interface Template {
  key: string;
  title: string;
  description: string;
  columns: Array<{key: string; label: string}>;
  tags: string[];
}

interface Job {
  id: string;
  name: string;
  template_key: string;
  format: string;
  status: string;
  rows: number;
  created_at: string;
  artifact?: {format: string; size_bytes: number} | null;
}

interface Schedule {
  id: string;
  name: string;
  template_key: string;
  format: string;
  interval_minutes: number;
  enabled: boolean;
}

const FORMATS = [
  {value: "csv", label: "CSV"},
  {value: "json", label: "JSON"},
  {value: "html", label: "HTML"},
  {value: "markdown", label: "Markdown"},
];

/** Reporting console: templates, ad-hoc rendering, job history and schedules. */
export default function ReportBuilder() {
  const toast = useToast();
  const [tab, setTab] = useState("templates");
  const [templateKey, setTemplateKey] = useState("inventory");
  const [format, setFormat] = useState("csv");
  const [name, setName] = useState("Operational report");
  const [scope, setScope] = useState("all sites");
  const [busy, setBusy] = useState(false);

  const templates = useAsync<Template[]>(
    () => api.get<Template[]>("/reports/templates"),
    [],
  );
  const jobs = useAsync<Job[]>(() => api.get<Job[]>("/reports/jobs"), [tab]);
  const schedules = useAsync<Schedule[]>(
    () => api.get<Schedule[]>("/reports/schedules"),
    [tab],
  );

  const template = useMemo(
    () => templates.data?.find((item) => item.key === templateKey),
    [templates.data, templateKey],
  );

  const render = async () => {
    setBusy(true);
    try {
      const response = await fetch("/api/v1/reports/render", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "*/*",
          Authorization: `Bearer ${localStorage.getItem("netpulse.token") ?? ""}`,
        },
        body: JSON.stringify({
          name: name || "Operational report",
          template_key: templateKey,
          format,
          context: {scope},
          rows: [],
        }),
      });
      if (!response.ok) {
        throw new ApiError(response.status, `Render failed (${response.status})`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${(name || "report").replace(/\s+/g, "-").toLowerCase()}.${format}`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast.success("Report generated");
      jobs.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Report generation failed.");
    } finally {
      setBusy(false);
    }
  };

  const removeSchedule = async (id: string) => {
    try {
      await api.del(`/reports/schedules/${id}`);
      toast.success("Schedule removed");
      schedules.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Delete failed.");
    }
  };

  const jobColumns: Column[] = [
    {key: "name", label: "Report"},
    {key: "template_key", label: "Template"},
    {key: "format", label: "Format"},
    {key: "rows", label: "Rows", render: (value) => <span className="np-mono">{String(value)}</span>},
    {
      key: "created_at",
      label: "Generated",
      render: (value) => formatRelativeTime(String(value)),
    },
    {
      key: "id",
      label: "",
      render: (_value, row) => (
        <a
          href={`/api/v1/reports/jobs/${String(row.id)}/artifact`}
          className="inline-flex items-center gap-1 text-accent hover:underline"
          aria-label={`Download ${String(row.name)}`}
        >
          <Download size={14} /> Download
        </a>
      ),
    },
  ];

  const scheduleColumns: Column[] = [
    {key: "name", label: "Schedule"},
    {key: "template_key", label: "Template"},
    {
      key: "interval_minutes",
      label: "Interval",
      render: (value) => `${String(value)} min`,
    },
    {key: "enabled", label: "State", render: (value) => (value ? "Enabled" : "Paused")},
    {
      key: "id",
      label: "",
      render: (_value, row) => (
        <Button
          size="sm"
          variant="danger"
          aria-label={`Delete ${String(row.name)}`}
          onClick={() => void removeSchedule(String(row.id))}
        >
          <Trash2 size={14} />
        </Button>
      ),
    },
  ];

  return (
    <>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-text">Reports</h1>
          <p className="text-sm text-muted">
            Generate operational exports from built-in templates.
          </p>
        </div>
        <Button variant="primary" loading={busy} onClick={() => void render()}>
          <FileText size={16} /> Generate report
        </Button>
      </div>

      <Panel title="Report builder">
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField
            label="Report name"
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
          <FormField
            label="Scope label"
            value={scope}
            onChange={(event) => setScope(event.target.value)}
          />
          <div>
            <p className="mb-1.5 text-xs font-medium text-muted">Template</p>
            <Select
              options={(templates.data ?? []).map((item) => ({
                value: item.key,
                label: item.title,
              }))}
              value={templateKey}
              onChange={setTemplateKey}
              placeholder="Choose template"
            />
          </div>
          <div>
            <p className="mb-1.5 text-xs font-medium text-muted">Format</p>
            <Select
              options={FORMATS}
              value={format}
              onChange={setFormat}
            />
          </div>
        </div>
        {template && (
          <p className="mt-3 text-xs text-muted">
            {template.description} · {template.columns.length} columns ·{" "}
            {template.tags.join(", ")}
          </p>
        )}
      </Panel>

      <Tabs
        items={[
          {id: "templates", label: "Templates"},
          {id: "jobs", label: "History"},
          {id: "schedules", label: "Schedules"},
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === "templates" ? (
        <Panel padded={false} title="Available templates">
          {templates.loading ? (
            <div className="p-4"><LoadingBlock rows={4} /></div>
          ) : templates.error ? (
            <ErrorState message={templates.error} onRetry={templates.reload} />
          ) : (
            <ul className="divide-y divide-line/60">
              {(templates.data ?? []).map((item) => (
                <li key={item.key} className="px-4 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-sm font-medium text-text">{item.title}</p>
                    <span className="np-mono text-xs text-muted">{item.key}</span>
                  </div>
                  <p className="mt-1 text-xs text-muted">{item.description}</p>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      ) : tab === "jobs" ? (
        <Panel padded={false} title="Generated reports">
          {jobs.loading ? (
            <div className="p-4"><LoadingBlock rows={4} /></div>
          ) : !jobs.data?.length ? (
            <EmptyState
              title="No reports generated"
              description="Use the builder above to export your first report."
              icon={<RefreshCw size={28} />}
            />
          ) : (
            <DataTable columns={jobColumns} data={jobs.data as unknown as Record<string, unknown>[]} />
          )}
        </Panel>
      ) : (
        <Panel padded={false} title="Recurring schedules">
          {schedules.loading ? (
            <div className="p-4"><LoadingBlock rows={4} /></div>
          ) : !schedules.data?.length ? (
            <EmptyState title="No schedules" description="Create a schedule from the API to automate exports." />
          ) : (
            <DataTable
              columns={scheduleColumns}
              data={schedules.data as unknown as Record<string, unknown>[]}
            />
          )}
        </Panel>
      )}
    </>
  );
}
