import { useState } from "react";
import {Plus, Trash2} from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {formatRelativeTime} from "@/lib/format";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Badge} from "@/components/ui/StatusDot";
import {DataTable, type Column} from "@/components/ui/DataTable";
import {Modal} from "@/components/ui/Modal";
import {FormField} from "@/components/ui/FormField";
import {Pagination} from "@/components/ui/Pagination";
import {useToast} from "@/components/ui/Toast";
import {EmptyState, ErrorState, LoadingBlock} from "@/components/ui/States";

interface Silence {
  id: string;
  name: string;
  description?: string | null;
  match_severities: string[];
  match_labels: Record<string, unknown>;
  starts_at: string;
  ends_at: string;
  is_active: boolean;
  priority: number;
  reason?: string | null;
}

interface SilencePage {
  items: Silence[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

interface FormState {
  name: string;
  description: string;
  severity: string;
  labelKey: string;
  labelValue: string;
  startsAt: string;
  endsAt: string;
  priority: number;
  reason: string;
}

function localInputValue(offsetMinutes: number): string {
  const date = new Date(Date.now() + offsetMinutes * 60_000);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function initialForm(): FormState {
  return {
    name: "",
    description: "",
    severity: "critical",
    labelKey: "",
    labelValue: "",
    startsAt: localInputValue(-5),
    endsAt: localInputValue(60),
    priority: 100,
    reason: "",
  };
}

/** CRUD console for time-scoped alert suppression policies. */
export default function AlertSilences() {
  const toast = useToast();
  const [page, setPage] = useState(1);
  const [form, setForm] = useState<FormState>(initialForm);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const silences = useAsync<SilencePage>(
    () =>
      api.get<SilencePage>("/alerting/silences", {
        page,
        page_size: 20,
      }),
    [page],
  );

  const closeDialog = () => {
    setDialogOpen(false);
    setFormError(null);
    setForm(initialForm());
  };

  const patch = (key: keyof FormState, value: string | number) =>
    setForm((current) => ({...current, [key]: value}));

  const create = async () => {
    setFormError(null);
    if (!form.name.trim()) {
      setFormError("A name is required.");
      return;
    }
    if (new Date(form.endsAt) <= new Date(form.startsAt)) {
      setFormError("End time must be after start time.");
      return;
    }
    setSaving(true);
    try {
      await api.post("/alerting/silences", {
        name: form.name.trim(),
        description: form.description || null,
        match_severities: form.severity ? [form.severity] : [],
        match_labels:
          form.labelKey.trim() && form.labelValue.trim()
            ? {[form.labelKey.trim()]: form.labelValue.trim()}
            : {},
        starts_at: new Date(form.startsAt).toISOString(),
        ends_at: new Date(form.endsAt).toISOString(),
        priority: form.priority,
        reason: form.reason || null,
        is_active: true,
      });
      toast.success(`Silence '${form.name.trim()}' created`);
      closeDialog();
      silences.reload();
    } catch (error) {
      setFormError(
        error instanceof ApiError ? error.message : "Could not create silence.",
      );
    } finally {
      setSaving(false);
    }
  };

  const remove = async (silence: Silence) => {
    try {
      await api.del(`/alerting/silences/${silence.id}`);
      toast.success(`Silence '${silence.name}' deleted`);
      silences.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Delete failed.");
    }
  };

  const columns: Column[] = [
    {
      key: "name",
      label: "Name",
      render: (value, row) => (
        <div>
          <p className="truncate font-medium text-text">{String(value)}</p>
          {row.description ? (
            <p className="truncate text-xs text-muted">{String(row.description)}</p>
          ) : null}
        </div>
      ),
    },
    {
      key: "match_severities",
      label: "Severities",
      render: (value) =>
        (Array.isArray(value) ? value : []).length ? (
          <div className="flex flex-wrap gap-1">
            {(value as string[]).map((severity) => (
              <Badge key={severity} status={severity}>
                {severity}
              </Badge>
            ))}
          </div>
        ) : (
          <span className="text-muted">All</span>
        ),
    },
    {
      key: "priority",
      label: "Priority",
      render: (value) => <span className="np-mono">{String(value)}</span>,
    },
    {
      key: "ends_at",
      label: "Ends",
      render: (value) => formatRelativeTime(String(value)),
    },
    {
      key: "is_active",
      label: "State",
      render: (value) => (
        <Badge status={value ? "active" : "inactive"}>
          {value ? "Active" : "Paused"}
        </Badge>
      ),
    },
    {
      key: "id",
      label: "",
      render: (_value, row) => (
        <Button
          size="sm"
          variant="danger"
          aria-label={`Delete ${String(row.name)}`}
          onClick={() => void remove(row as unknown as Silence)}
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
          <h1 className="text-lg font-semibold text-text">Alert silences</h1>
          <p className="text-sm text-muted">
            Suppress matching alerts during planned work or incident triage.
          </p>
        </div>
        <Button variant="primary" onClick={() => setDialogOpen(true)}>
          <Plus size={16} /> New silence
        </Button>
      </div>

      <Panel padded={false} title="Suppression policies">
        {silences.loading ? (
          <div className="p-4">
            <LoadingBlock rows={5} />
          </div>
        ) : silences.error ? (
          <ErrorState message={silences.error} onRetry={silences.reload} />
        ) : !silences.data?.items.length ? (
          <EmptyState
            title="No silences configured"
            description="Create a time-scoped rule to quiet noisy alerts."
            action={<Button onClick={() => setDialogOpen(true)}>Create silence</Button>}
          />
        ) : (
          <>
            <DataTable
              columns={columns}
              data={silences.data.items as unknown as Record<string, unknown>[]}
              pageSize={20}
            />
            <div className="p-3">
              <Pagination
                page={page}
                pageSize={20}
                total={silences.data.total}
                onPageChange={setPage}
              />
            </div>
          </>
        )}
      </Panel>

      <Modal
        open={dialogOpen}
        onClose={closeDialog}
        title="Create alert silence"
        description="Matching alerts are recorded as suppressed instead of firing."
        footer={
          <>
            <Button onClick={closeDialog}>Cancel</Button>
            <Button variant="primary" loading={saving} onClick={() => void create()}>
              Create
            </Button>
          </>
        }
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField
            label="Name"
            value={form.name}
            onChange={(event) => patch("name", event.target.value)}
            placeholder="Deployment quiet hours"
          />
          <FormField
            label="Priority"
            type="number"
            min={0}
            value={form.priority}
            onChange={(event) => patch("priority", Number(event.target.value))}
          />
          <FormField
            label="Starts at"
            type="datetime-local"
            value={form.startsAt}
            onChange={(event) => patch("startsAt", event.target.value)}
          />
          <FormField
            label="Ends at"
            type="datetime-local"
            value={form.endsAt}
            onChange={(event) => patch("endsAt", event.target.value)}
          />
          <FormField
            label="Severity"
            value={form.severity}
            onChange={(event) => patch("severity", event.target.value)}
            hint="critical, warning, info or emergency"
          />
          <FormField
            label="Reason"
            value={form.reason}
            onChange={(event) => patch("reason", event.target.value)}
            placeholder="Change window CHG-1234"
          />
          <FormField
            label="Label key (optional)"
            value={form.labelKey}
            onChange={(event) => patch("labelKey", event.target.value)}
            placeholder="host"
          />
          <FormField
            label="Label value (optional)"
            value={form.labelValue}
            onChange={(event) => patch("labelValue", event.target.value)}
            placeholder="web-01"
          />
          <div className="sm:col-span-2">
            <FormField
              label="Description"
              value={form.description}
              onChange={(event) => patch("description", event.target.value)}
              placeholder="Why this suppression is needed"
            />
          </div>
        </div>
        {formError && <p className="mt-3 text-sm text-crit">{formError}</p>}
      </Modal>
    </>
  );
}
