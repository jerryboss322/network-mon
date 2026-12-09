import { useCallback, useMemo, useState } from "react";
import { Plus, Trash2, Edit3, Filter, Search } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { statusToTone } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { Modal } from "@/components/ui/Modal";
import { FormField } from "@/components/ui/FormField";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Badge } from "@/components/ui/StatusDot";

interface Device {
  id: string;
  hostname: string;
  management_ip: string;
  vendor: string;
  device_type: string;
  status: string;
  site_name?: string | null;
}

interface DeviceList {
  items: Device[];
  meta: { total: number };
}

interface CreateDeviceRequest {
  hostname: string;
  management_ip: string;
  vendor: string;
  device_type: string;
  status: string;
}

const VENDORS = ["Cisco", "Arista", "Juniper", "Palo Alto", "F5", "HPE", "Linux", "Other"];
const DEVICE_TYPES = ["router", "switch", "firewall", "load_balancer", "access_point", "other"];
const STATUSES = ["up", "down", "degraded", "warning", "maintenance", "critical", "unknown"];

/** Full CMDB device inventory: filtered list, create, edit, and delete devices. */
export default function Inventory() {
  const toast = useToast();
  const [openCreate, setOpenCreate] = useState(false);
  const [openEdit, setOpenEdit] = useState(false);
  const [editing, setEditing] = useState<Device | null>(null);
  const [createForm, setCreateForm] = useState<CreateDeviceRequest>({
    hostname: "",
    management_ip: "",
    vendor: "Other",
    device_type: "other",
    status: "up",
  });
  const [editForm, setEditForm] = useState<CreateDeviceRequest>({
    hostname: "",
    management_ip: "",
    vendor: "Other",
    device_type: "other",
    status: "up",
  });
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [filterVendor, setFilterVendor] = useState<string>("");
  const [filterType, setFilterType] = useState<string>("");
  const [search, setSearch] = useState<string>("");

  const devices = useAsync<DeviceList>(
    () =>
      api.get<DeviceList>("/devices", {
        page_size: 100,
        status: filterStatus || undefined,
        vendor: filterVendor || undefined,
        device_type: filterType || undefined,
        search: search || undefined,
      }),
    [filterStatus, filterVendor, filterType, search],
  );

  const handleCreate = useCallback(async () => {
    try {
      await api.post<Device>("/devices", createForm);
      setOpenCreate(false);
      setCreateForm({
        hostname: "",
        management_ip: "",
        vendor: "Other",
        device_type: "other",
        status: "up",
      });
      devices.reload();
      toast.success("Device created");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Create failed.");
    }
  }, [createForm, devices, toast]);

  const handleUpdate = useCallback(async () => {
    if (!editing) return;
    try {
      await api.patch(`/devices/${editing.id}`, editForm);
      setOpenEdit(false);
      setEditing(null);
      devices.reload();
      toast.success("Device updated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Update failed.");
    }
  }, [editing, editForm, devices, toast]);

  const handleDelete = useCallback(async (id: string) => {
    if (!window.confirm("Delete this device? This cannot be undone.")) return;
    try {
      await api.del(`/devices/${id}`);
      devices.reload();
      toast.success("Device deleted");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Delete failed.");
    }
  }, [devices, toast]);

  const columns: Column[] = useMemo(
    () => [
      {
        key: "hostname",
        label: "Hostname",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{String(value)}</span>,
      },
      {
        key: "management_ip",
        label: "Management IP",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm text-muted">{String(value)}</span>,
      },
      {
        key: "vendor",
        label: "Vendor",
        sortable: true,
        render: (value: unknown) => <Badge tone="info">{String(value)}</Badge>,
      },
      {
        key: "device_type",
        label: "Type",
        sortable: true,
        render: (value: unknown) => <Badge tone="muted">{String(value)}</Badge>,
      },
      {
        key: "status",
        label: "Status",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={statusToTone(String(value))}>
            {String(value).charAt(0).toUpperCase() + String(value).slice(1)}
          </Badge>
        ),
      },
      {
        key: "actions",
        label: "",
        render: (_value: unknown, row: Record<string, unknown>) => (
          <div className="flex gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setEditForm({
                  hostname: String(row["hostname"] ?? ""),
                  management_ip: String(row["management_ip"] ?? ""),
                  vendor: String(row["vendor"] ?? ""),
                  device_type: String(row["device_type"] ?? ""),
                  status: String(row["status"] ?? ""),
                });
                setEditing(row as unknown as Device);
                setOpenEdit(true);
              }}
            >
              <Edit3 size={14} /> Edit
            </Button>
            <Button
              variant="danger"
              size="sm"
              onClick={() => handleDelete(String(row["id"]))}
            >
              <Trash2 size={14} /> Delete
            </Button>
          </div>
        ),
      },
    ],
    [handleDelete],
  );

  const filtered = useMemo(() => {
    const items = devices.data?.items ?? [];
    return items.filter((d) => {
      const haystack = `${d.hostname} ${d.management_ip} ${d.vendor} ${d.device_type}`.toLowerCase();
      return haystack.includes(search.toLowerCase());
    });
  }, [devices.data?.items, search]);

  const statusCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const d of devices.data?.items ?? []) {
      counts[d.status] = (counts[d.status] ?? 0) + 1;
    }
    return counts;
  }, [devices.data?.items]);

  return (
    <ToastProvider>
      <>
        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-semibold text-text">Device inventory</h1>
              <p className="text-sm text-muted">
                Manage CMDB devices: create, edit, filter, and delete network assets.
              </p>
            </div>
            <Button variant="primary" onClick={() => setOpenCreate(true)}>
              <Plus size={16} /> Add device
            </Button>
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            {["up", "down", "degraded", "warning"].map((sev) => (
              <div key={sev} className="np-panel p-4">
                <p className="np-label">{sev}</p>
                <p className="np-mono text-xl font-semibold">{statusCounts[sev] ?? 0}</p>
              </div>
            ))}
            <div className="np-panel p-4">
              <p className="np-label">Total devices</p>
              <p className="np-mono text-xl font-semibold">{filtered.length}</p>
            </div>
          </div>

          <div className="np-panel">
            <div className="flex flex-col sm:flex-row sm:items-end gap-3">
              <div className="flex items-center gap-2">
                <Search size={16} className="h-4 w-4 text-muted" />
                <Input
                  placeholder="Search hostname, IP, vendor, type…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="w-80"
                />
              </div>
              <div className="flex items-center gap-2">
                <Filter size={16} className="h-4 w-4 text-muted" />
                <Select
                  options={STATUSES.map((s) => ({ value: s, label: s.charAt(0).toUpperCase() + s.slice(1) }))}
                  value={filterStatus || undefined}
                  placeholder="Status"
                  onChange={setFilterStatus}
                />
                <Select
                  options={VENDORS.map((v) => ({ value: v, label: v }))}
                  value={filterVendor || undefined}
                  placeholder="Vendor"
                  onChange={setFilterVendor}
                />
                <Select
                  options={DEVICE_TYPES.map((t) => ({ value: t, label: t.charAt(0).toUpperCase() + t.slice(1) }))}
                  value={filterType || undefined}
                  placeholder="Type"
                  onChange={setFilterType}
                />
              </div>
              <Button variant="secondary" size="sm" onClick={() => devices.reload()}>
                Refresh
              </Button>
            </div>

            <div className="mt-4">
              {devices.loading ? (
                <div className="p-4"><LoadingBlock rows={6} /></div>
              ) : devices.error ? (
                <ErrorState message={devices.error} onRetry={devices.reload} />
              ) : filtered.length === 0 ? (
                <EmptyState
                  title="No devices match"
                  description="Try clearing a filter or add your first device."
                  action={<Button variant="secondary" onClick={() => setOpenCreate(true)}>Add device</Button>}
                />
              ) : (
                <div className="np-scroll max-h-[640px] overflow-auto">
                  <DataTable columns={columns} data={filtered as unknown as Record<string, unknown>[]} pageSize={25} />
                </div>
              )}
            </div>
          </div>

          <Modal
            open={openCreate}
            onClose={() => setOpenCreate(false)}
            title="Add device"
            description="Onboard a new managed network device into the CMDB."
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenCreate(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleCreate} loading={devices.loading}>
                  Create device
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Hostname" required value={createForm.hostname} onChange={(e) => setCreateForm({ ...createForm, hostname: e.target.value })} />
              <FormField label="Management IP" type="text" required value={createForm.management_ip} onChange={(e) => setCreateForm({ ...createForm, management_ip: e.target.value })} />
              <FormField label="Vendor" value={createForm.vendor} onChange={(e) => setCreateForm({ ...createForm, vendor: e.target.value })} />
              <FormField label="Device type" value={createForm.device_type} onChange={(e) => setCreateForm({ ...createForm, device_type: e.target.value })} />
              <FormField label="Status" value={createForm.status} onChange={(e) => setCreateForm({ ...createForm, status: e.target.value })} />
            </div>
          </Modal>

          <Modal
            open={openEdit}
            onClose={() => setOpenEdit(false)}
            title="Edit device"
            description={editing ? `Update settings for ${editing.hostname}.` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenEdit(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleUpdate} loading={devices.loading}>
                  Save changes
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Hostname" required value={editForm.hostname} onChange={(e) => setEditForm({ ...editForm, hostname: e.target.value })} />
              <FormField label="Management IP" type="text" required value={editForm.management_ip} onChange={(e) => setEditForm({ ...editForm, management_ip: e.target.value })} />
              <FormField label="Vendor" value={editForm.vendor} onChange={(e) => setEditForm({ ...editForm, vendor: e.target.value })} />
              <FormField label="Device type" value={editForm.device_type} onChange={(e) => setEditForm({ ...editForm, device_type: e.target.value })} />
              <FormField label="Status" value={editForm.status} onChange={(e) => setEditForm({ ...editForm, status: e.target.value })} />
            </div>
          </Modal>
        </div>
        </>
      </ToastProvider>
  );
}
