import { useState } from "react";
import {CheckCircle2, Play, Send, ShieldCheck, XCircle} from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {formatDateTime, formatRelativeTime} from "@/lib/format";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Badge} from "@/components/ui/StatusDot";
import {Tabs} from "@/components/ui/Tabs";
import {FormField} from "@/components/ui/FormField";
import {Modal} from "@/components/ui/Modal";
import {Select} from "@/components/ui/Select";
import {useToast} from "@/components/ui/Toast";
import {EmptyState, ErrorState, LoadingBlock} from "@/components/ui/States";

interface Change {
  id: string;
  title: string;
  description: string;
  risk: "low" | "medium" | "high";
  state: string;
  device_ids: string[];
  site_ids: string[];
  requested_by?: string | null;
  approver?: string | null;
  window_start?: string | null;
  window_end?: string | null;
  notes: string[];
  created_at: string;
}


function toLocalInput(value: string): string {
  const date = new Date(value);
  const pad = (part: number) => String(part).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Change calendar and approval console. */
export default function Changes() {
  const toast = useToast();
  const [tab, setTab] = useState("open");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({
    title: "",
    description: "",
    risk: "low",
    deviceId: "",
    start: toLocalInput(new Date(Date.now() + 3_600_000).toISOString()),
    end: toLocalInput(new Date(Date.now() + 5_400_000).toISOString()),
  });

  const stateFilter = tab === "open" ? undefined : tab;
  const changes = useAsync<Change[]>(
    () => api.get<Change[]>("/changes", { state: stateFilter }),
    [tab],
  );

  const act = async (change: Change, action: string, body: Record<string, unknown> = {}) => {
    setBusy(true);
    try {
      const response = await api.post<Change>(`/changes/${change.id}/${action}`, body);
      toast.success(`${change.title}: ${action.replace("_", " ")}`);
      changes.reload();
      return response;
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Change action failed.");
      return null;
    } finally {
      setBusy(false);
    }
  };

  const create = async () => {
    if (form.title.trim().length < 3) {
      toast.error("Enter a descriptive change title.");
      return;
    }
    setBusy(true);
    try {
      await api.post("/changes", {
        title: form.title.trim(),
        description: form.description,
        risk: form.risk,
        device_ids: form.deviceId ? [form.deviceId] : [],
        window_start: new Date(form.start).toISOString(),
        window_end: new Date(form.end).toISOString(),
      });
      toast.success("Change request created");
      setDialogOpen(false);
      changes.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Create failed.");
    } finally {
      setBusy(false);
    }
  };

  const visible = (changes.data ?? []).filter((item) =>
    tab === "open" ? !["completed", "failed", "cancelled"].includes(item.state) : true,
  );

  return (
    <>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-text">Changes</h1>
          <p className="text-sm text-muted">Review, approve and execute planned network work.</p>
        </div>
        <Button variant="primary" onClick={() => setDialogOpen(true)}>New change</Button>
      </div>

      <Tabs
        items={[
          {id: "open", label: "Open"},
          {id: "scheduled", label: "Scheduled"},
          {id: "in_progress", label: "In progress"},
          {id: "completed", label: "Completed"},
        ]}
        value={tab}
        onChange={setTab}
      />

      <Panel padded={false} title={`${tab.replace("_", " ")} changes`}>
        {changes.loading ? (
          <div className="p-4"><LoadingBlock rows={5} /></div>
        ) : changes.error ? (
          <ErrorState message={changes.error} onRetry={changes.reload} />
        ) : !visible.length ? (
          <EmptyState title="No changes" description="Create a change request to get started." />
        ) : (
          <ul className="divide-y divide-line/60">
            {visible.map((change) => (
              <li key={change.id} className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <p className="truncate text-sm font-medium text-text">{change.title}</p>
                    <Badge tone={change.risk === "high" ? "crit" : change.risk === "medium" ? "warn" : "ok"}>
                      {change.risk}
                    </Badge>
                    <Badge status={change.state}>{change.state.replace("_", " ")}</Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted">
                    {change.description || "No description"}
                    {change.window_start ? ` · ${formatDateTime(change.window_start)}` : ""}
                    {change.notes.length ? ` · ${formatRelativeTime(change.created_at)}` : ""}
                  </p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                  {change.state === "draft" && (
                    <Button size="sm" loading={busy} onClick={() => void act(change, "submit")}>
                      <Send size={14} /> Submit
                    </Button>
                  )}
                  {change.state === "pending" && (
                    <Button size="sm" variant="primary" loading={busy} onClick={() => void act(change, "approve", {approver: "web", note: "Approved in console"})}>
                      <ShieldCheck size={14} /> Approve
                    </Button>
                  )}
                  {["approved", "scheduled"].includes(change.state) && (
                    <Button size="sm" variant="primary" loading={busy} onClick={() => void act(change, "start", {actor: "web"})}>
                      <Play size={14} /> Start
                    </Button>
                  )}
                  {change.state === "in_progress" && (
                    <>
                      <Button size="sm" loading={busy} onClick={() => void act(change, "complete", {actor: "web", success: true})}>
                        <CheckCircle2 size={14} /> Complete
                      </Button>
                      <Button size="sm" variant="danger" loading={busy} onClick={() => void act(change, "complete", {actor: "web", success: false})}>
                        <XCircle size={14} /> Fail
                      </Button>
                    </>
                  )}
                  {!["completed", "failed", "cancelled"].includes(change.state) && (
                    <Button size="sm" variant="danger" loading={busy} onClick={() => void act(change, "cancel", {actor: "web"})}>
                      Cancel
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Modal
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        title="New change request"
        footer={<>
          <Button onClick={() => setDialogOpen(false)}>Cancel</Button>
          <Button variant="primary" loading={busy} onClick={() => void create()}>Create</Button>
        </>}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Title" value={form.title} onChange={(event) => setForm({...form, title: event.target.value})} />
          <FormField label="Device ID" value={form.deviceId} onChange={(event) => setForm({...form, deviceId: event.target.value})} />
          <div>
            <p className="mb-1.5 text-xs font-medium text-muted">Risk</p>
            <Select
              options={[
                {value: "low", label: "Low"},
                {value: "medium", label: "Medium"},
                {value: "high", label: "High"},
              ]}
              value={form.risk}
              onChange={(value) => setForm({...form, risk: value})}
            />
          </div>
          <FormField label="Description" value={form.description} onChange={(event) => setForm({...form, description: event.target.value})} />
          <FormField label="Starts" type="datetime-local" value={form.start} onChange={(event) => setForm({...form, start: event.target.value})} />
          <FormField label="Ends" type="datetime-local" value={form.end} onChange={(event) => setForm({...form, end: event.target.value})} />
        </div>
      </Modal>
    </>
  );
}
