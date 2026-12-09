import { useCallback, useMemo, useState } from "react";
import { Bell, Clock, Check } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatRelativeTime, statusToTone } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { Modal } from "@/components/ui/Modal";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Badge } from "@/components/ui/StatusDot";

interface AlertItem {
  id: string;
  title: string;
  message: string;
  severity: string;
  status: string;
  device_id?: string | null;
  metric_name?: string | null;
  triggered_at: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
}

interface AlertList {
  items: AlertItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

const SEVERITIES = ["critical", "high", "warning", "info"];
const STATUSES = ["firing", "acknowledged", "resolved", "suppressed"];

/** Alert feed: severity triage, filtering, acknowledge and resolve actions. */
export default function Alerting() {
  const toast = useToast();
  const [openAck, setOpenAck] = useState(false);
  const [openResolve, setOpenResolve] = useState(false);
  const [actingOn, setActingOn] = useState<AlertItem | null>(null);
  const [ackComment, setAckComment] = useState("");
  const [resolveComment, setResolveComment] = useState("");
  const [filterSeverity, setFilterSeverity] = useState<string>("");
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [search, setSearch] = useState<string>("");

  const alerts = useAsync<AlertList>(
    () =>
      api.get<AlertList>("/alerting/alerts", {
        page_size: 100,
        severity: filterSeverity || undefined,
        status: filterStatus || undefined,
        search: search || undefined,
      }),
    [filterSeverity, filterStatus, search],
  );

  const items = useMemo(() => {
    const list = alerts.data?.items ?? [];
    return list.filter((a) => {
      const hay = `${a.title} ${a.message} ${a.device_id ?? ""} ${a.severity} ${a.status}`.toLowerCase();
      return hay.includes(search.toLowerCase());
    });
  }, [alerts.data?.items, search]);

  const { reload } = alerts;

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const a of alerts.data?.items ?? []) c[a.severity] = (c[a.severity] ?? 0) + 1;
    return c;
  }, [alerts.data?.items]);

  const handleAck = useCallback(async () => {
    if (!actingOn) return;
    try {
      await api.post(`/alerting/alerts/${actingOn.id}/acknowledge`, { comment: ackComment || undefined });
      setOpenAck(false);
      setActingOn(null);
      setAckComment("");
      reload();
      toast.success("Alert acknowledged");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Acknowledge failed.");
    }
  }, [actingOn, ackComment, reload, toast]);

  const handleResolve = useCallback(async () => {
    if (!actingOn) return;
    try {
      await api.post(`/alerting/alerts/${actingOn.id}/resolve`, {
        comment: resolveComment || undefined,
        auto_resolved: false,
      });
      setOpenResolve(false);
      setActingOn(null);
      setResolveComment("");
      reload();
      toast.success("Alert resolved");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Resolve failed.");
    }
  }, [actingOn, resolveComment, reload, toast]);

  const handleClearFilters = useCallback(() => {
    setFilterSeverity("");
    setFilterStatus("");
    setSearch("");
    reload();
  }, [reload]);

  const columns: Column[] = useMemo(
    () => [
      {
        key: "title",
        label: "Title",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm truncate max-w-[220px]">{String(value)}</span>,
      },
      {
        key: "severity",
        label: "Severity",
        sortable: true,
        render: (value: unknown) => <Badge tone={statusToTone(String(value))}>{String(value).toUpperCase()}</Badge>,
      },
      {
        key: "status",
        label: "Status",
        sortable: true,
        render: (value: unknown) => <Badge tone="muted">{String(value).charAt(0).toUpperCase() + String(value).slice(1)}</Badge>,
      },
      {
        key: "device_id",
        label: "Device",
        sortable: true,
        render: (value: unknown) => (value ? <span className="np-mono text-xs text-muted">{String(value)}</span> : <span className="text-xs text-muted">—</span>),
      },
      {
        key: "triggered_at",
        label: "Triggered",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-xs text-muted">{formatRelativeTime(String(value))}</span>,
      },
      {
        key: "actions",
        label: "",
        render: (_value: unknown, row: Record<string, unknown>) => (
          <div className="flex gap-2">
            <Button
              variant="ghost"
              size="sm"
              disabled={String(row["status"]) === "resolved" || String(row["status"]) === "suppressed"}
              onClick={() => {
                setActingOn(row as unknown as AlertItem);
                setOpenAck(true);
              }}
            >
              <Clock size={14} /> Ack
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={String(row["status"]) === "resolved"}
              onClick={() => {
                setActingOn(row as unknown as AlertItem);
                setOpenResolve(true);
              }}
            >
              <Check size={14} /> Resolve
            </Button>
          </div>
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
              <h1 className="text-lg font-semibold text-text">Alerting</h1>
              <p className="text-sm text-muted">
                Triage, acknowledge, and resolve alert events across the fleet.
              </p>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-5">
            {SEVERITIES.map((sev) => (
              <div key={sev} className="np-panel p-4">
                <p className="np-label">{sev}</p>
                <p className="np-mono text-xl font-semibold">{counts[sev] ?? 0}</p>
              </div>
            ))}
            <div className="np-panel p-4">
              <p className="np-label">Total alerts</p>
              <p className="np-mono text-xl font-semibold">{items.length}</p>
            </div>
          </div>

          <div className="np-panel">
            <div className="flex flex-col sm:flex-row sm:items-end gap-3">
              <div className="flex items-center gap-2">
                <Bell size={16} className="h-4 w-4 text-muted" />
                <Input
                  placeholder="Search title, message, device…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="w-80"
                />
              </div>
              <div className="flex items-center gap-2">
                <Select
                  options={SEVERITIES.map((s) => ({ value: s, label: s.charAt(0).toUpperCase() + s.slice(1) }))}
                  value={filterSeverity || undefined}
                  placeholder="Severity"
                  onChange={setFilterSeverity}
                />
                <Select
                  options={STATUSES.map((s) => ({ value: s, label: s.charAt(0).toUpperCase() + s.slice(1) }))}
                  value={filterStatus || undefined}
                  placeholder="Status"
                  onChange={setFilterStatus}
                />
              </div>
              <Button variant="secondary" size="sm" onClick={() => alerts.reload()}>
                Refresh
              </Button>
            </div>

            <div className="mt-4">
              {alerts.loading ? (
                <div className="p-4"><LoadingBlock rows={6} /></div>
              ) : alerts.error ? (
                <ErrorState message={alerts.error} onRetry={alerts.reload} />
              ) : items.length === 0 ? (
                <EmptyState
                  title="No alerts"
                  description="No alert events match the current filters."
                  action={<Button variant="secondary" onClick={handleClearFilters}>Clear filters</Button>}
                />
              ) : (
                <div className="np-scroll max-h-[640px] overflow-auto">
                  <DataTable columns={columns} data={items as unknown as Record<string, unknown>[]} pageSize={25} />
                </div>
              )}
            </div>
          </div>

          <Modal
            open={openAck}
            onClose={() => setOpenAck(false)}
            title="Acknowledge alert"
            description={actingOn ? `Acknowledge "${actingOn.title}".` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenAck(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleAck} loading={alerts.loading}>
                  Acknowledge
                </Button>
              </>
            }
          >
            <div className="flex flex-col gap-1.5">
              <label className="text-xs font-medium text-muted">Comment (optional)</label>
              <textarea
                value={ackComment}
                onChange={(e) => setAckComment(e.target.value)}
                rows={3}
                className="h-10 w-full rounded-control border border-line bg-bg px-3 text-sm text-text placeholder:text-muted/70 focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40"
              />
            </div>
          </Modal>

          <Modal
            open={openResolve}
            onClose={() => setOpenResolve(false)}
            title="Resolve alert"
            description={actingOn ? `Resolve "${actingOn.title}".` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenResolve(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleResolve} loading={alerts.loading}>
                  Resolve
                </Button>
              </>
            }
          >
            <div className="flex flex-col gap-1.5">
              <label className="text-xs font-medium text-muted">Comment (optional)</label>
              <textarea
                value={resolveComment}
                onChange={(e) => setResolveComment(e.target.value)}
                rows={3}
                className="h-10 w-full rounded-control border border-line bg-bg px-3 text-sm text-text placeholder:text-muted/70 focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40"
              />
            </div>
          </Modal>
          </div>
        </>
    </ToastProvider>
  );
}
