import { useCallback, useMemo, useState } from "react";
import { Plus, Trash2, Edit3, Filter, Search } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatPercent } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { Modal } from "@/components/ui/Modal";
import { FormField } from "@/components/ui/FormField";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Badge } from "@/components/ui/StatusDot";

interface Subnet {
  id: string;
  cidr: string;
  name: string;
  description?: string | null;
  gateway_ip?: string | null;
  vlan_number?: number | null;
  total_usable_hosts: number;
  allocated_count: number;
  available_count: number;
  utilization_pct: number;
  dhcp_enabled: boolean;
}

interface SubnetList {
  items: Subnet[];
  meta: { total: number };
}

interface CreateSubnetRequest {
  cidr: string;
  name: string;
  description: string;
  gateway_ip: string;
  vlan_number: string;
  dhcp_enabled: boolean;
}

interface UpdateSubnetRequest {
  name: string;
  description: string;
  gateway_ip: string;
  vlan_number: string;
  dhcp_enabled: boolean;
}

function utilTone(pct: number): "ok" | "warn" | "crit" {
  if (pct >= 95) return "crit";
  if (pct >= 80) return "warn";
  return "ok";
}

/** IPAM subnet inventory: filtered list, create, edit, and delete subnets. */
export default function Ipam() {
  const toast = useToast();
  const [openCreate, setOpenCreate] = useState(false);
  const [openEdit, setOpenEdit] = useState(false);
  const [editing, setEditing] = useState<Subnet | null>(null);
  const [createForm, setCreateForm] = useState<CreateSubnetRequest>({
    cidr: "",
    name: "",
    description: "",
    gateway_ip: "",
    vlan_number: "",
    dhcp_enabled: false,
  });
  const [editForm, setEditForm] = useState<UpdateSubnetRequest>({
    name: "",
    description: "",
    gateway_ip: "",
    vlan_number: "",
    dhcp_enabled: false,
  });
  const [filterSearch, setFilterSearch] = useState<string>("");
  const [filterDhcp, setFilterDhcp] = useState<string>("");
  const [showUtilization, setShowUtilization] = useState(false);

  const subnets = useAsync<SubnetList>(
    () =>
      api.get<SubnetList>("/subnets", {
        page_size: 100,
        search: filterSearch || undefined,
        dhcp_enabled: filterDhcp === "true" ? true : filterDhcp === "false" ? false : undefined,
      }),
    [filterSearch, filterDhcp],
  );

  const { reload } = subnets;

  const handleCreate = useCallback(async () => {
    try {
      await api.post<Subnet>("/subnets", {
        cidr: createForm.cidr,
        name: createForm.name,
        description: createForm.description || undefined,
        gateway_ip: createForm.gateway_ip || undefined,
        vlan_number: createForm.vlan_number ? Number(createForm.vlan_number) : undefined,
        dhcp_enabled: createForm.dhcp_enabled,
      });
      setOpenCreate(false);
      setCreateForm({ cidr: "", name: "", description: "", gateway_ip: "", vlan_number: "", dhcp_enabled: false });
      reload();
      toast.success("Subnet created");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Create failed.");
    }
  }, [createForm, reload, toast]);

  const handleUpdate = useCallback(async () => {
    if (!editing) return;
    try {
      await api.patch(`/subnets/${editing.id}`, {
        name: editForm.name,
        description: editForm.description || undefined,
        gateway_ip: editForm.gateway_ip || undefined,
        vlan_number: editForm.vlan_number ? Number(editForm.vlan_number) : undefined,
        dhcp_enabled: editForm.dhcp_enabled,
      });
      setOpenEdit(false);
      setEditing(null);
      reload();
      toast.success("Subnet updated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Update failed.");
    }
  }, [editing, editForm, reload, toast]);

  const handleDelete = useCallback(async (id: string) => {
    if (!window.confirm("Delete this subnet? This cannot be undone.")) return;
    try {
      await api.del(`/subnets/${id}`);
      reload();
      toast.success("Subnet deleted");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Delete failed.");
    }
  }, [reload, toast]);

  const columns: Column[] = useMemo(
    () => [
      {
        key: "cidr",
        label: "Subnet",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{String(value)}</span>,
      },
      {
        key: "dhcp_enabled",
        label: "DHCP",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={value ? "ok" : "muted"}>{value ? "enabled" : "disabled"}</Badge>
        ),
      },
      {
        key: "gateway_ip",
        label: "Gateway",
        sortable: true,
        render: (value: unknown) => (value ? <span className="np-mono text-xs text-muted">{String(value)}</span> : <span className="text-xs text-muted">—</span>),
      },
      {
        key: "utilization_pct",
        label: "Utilization",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={utilTone(Number(value))}>{formatPercent(Number(value))}</Badge>
        ),
      },
      {
        key: "dhcp_enabled",
        label: "DHCP",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={value ? "ok" : "muted"}>{value ? "enabled" : "disabled"}</Badge>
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
                  name: String(row["name"] ?? ""),
                  description: String(row["description"] ?? ""),
                  gateway_ip: String(row["gateway_ip"] ?? ""),
                  vlan_number: String(row["vlan_number"] ?? ""),
                  dhcp_enabled: !!row["dhcp_enabled"],
                });
                setEditing(row as unknown as Subnet);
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
    const items = subnets.data?.items ?? [];
    return showUtilization ? items.filter((s) => s.utilization_pct > 0) : items;
  }, [subnets.data?.items, showUtilization]);

  const totalAllocated = useMemo(
    () => filtered.reduce((s, x) => s + x.allocated_count, 0),
    [filtered],
  );
  const totalHosts = useMemo(() => filtered.reduce((s, x) => s + x.total_usable_hosts, 0), [filtered]);

  return (
    <ToastProvider>
      <>
        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-semibold text-text">IPAM</h1>
              <p className="text-sm text-muted">
                Track IPv4/IPv6 subnets, utilization, and DHCP scope across the estate.
              </p>
            </div>
            <Button variant="primary" onClick={() => setOpenCreate(true)}>
              <Plus size={16} /> Add subnet
            </Button>
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            <div className="np-panel p-4">
              <p className="np-label">Subnets</p>
              <p className="np-mono text-xl font-semibold">{filtered.length}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Allocated IPs</p>
              <p className="np-mono text-xl font-semibold">{totalAllocated}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Total hosts</p>
              <p className="np-mono text-xl font-semibold">{totalHosts}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">DHCP enabled</p>
              <p className="np-mono text-xl font-semibold">
                {subnets.data?.items.filter((s) => s.dhcp_enabled).length ?? "—"}
              </p>
            </div>
          </div>

          <div className="np-panel">
            <div className="flex flex-col sm:flex-row sm:items-end gap-3">
              <div className="flex items-center gap-2">
                <Search size={16} className="h-4 w-4 text-muted" />
                <Input
                  placeholder="Search CIDR, name, gateway…"
                  value={filterSearch}
                  onChange={(e) => setFilterSearch(e.target.value)}
                  className="w-80"
                />
              </div>
              <div className="flex items-center gap-2">
                <Filter size={16} className="h-4 w-4 text-muted" />
                <Select
                  options={[
                    { value: "", label: "DHCP" },
                    { value: "true", label: "Enabled" },
                    { value: "false", label: "Disabled" },
                  ]}
                  value={filterDhcp || undefined}
                  placeholder="DHCP"
                  onChange={setFilterDhcp}
                />
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setShowUtilization((v) => !v)}
              >
                {showUtilization ? "Show all" : "Utilized only"}
              </Button>
              <Button variant="secondary" size="sm" onClick={() => subnets.reload()}>
                Refresh
              </Button>
            </div>

            <div className="mt-4">
              {subnets.loading ? (
                <div className="p-4"><LoadingBlock rows={6} /></div>
              ) : subnets.error ? (
                <ErrorState message={subnets.error} onRetry={subnets.reload} />
              ) : filtered.length === 0 ? (
                <EmptyState
                  title="No subnets"
                  description="Add a subnet to start tracking IP utilization."
                  action={<Button variant="secondary" onClick={() => setOpenCreate(true)}>Add subnet</Button>}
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
            title="Add subnet"
            description="Onboard a new IPv4/IPv6 subnet into IPAM."
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenCreate(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleCreate} loading={subnets.loading}>
                  Create subnet
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="CIDR" required value={createForm.cidr} onChange={(e) => setCreateForm({ ...createForm, cidr: e.target.value })} />
              <FormField label="Name" required value={createForm.name} onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })} />
              <FormField label="Description" value={createForm.description} onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} />
              <FormField label="Gateway IP" type="text" value={createForm.gateway_ip} onChange={(e) => setCreateForm({ ...createForm, gateway_ip: e.target.value })} />
              <FormField label="VLAN number" type="number" value={createForm.vlan_number} onChange={(e) => setCreateForm({ ...createForm, vlan_number: e.target.value })} />
              <FormField
                label="DHCP enabled"
                type="checkbox"
                checked={createForm.dhcp_enabled}
                onChange={(e) => setCreateForm({ ...createForm, dhcp_enabled: e.target.checked })}
              />
            </div>
          </Modal>

          <Modal
            open={openEdit}
            onClose={() => setOpenEdit(false)}
            title="Edit subnet"
            description={editing ? `Update settings for ${editing.cidr}.` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenEdit(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleUpdate} loading={subnets.loading}>
                  Save changes
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Name" required value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} />
              <FormField label="Description" value={editForm.description} onChange={(e) => setEditForm({ ...editForm, description: e.target.value })} />
              <FormField label="Gateway IP" type="text" value={editForm.gateway_ip} onChange={(e) => setEditForm({ ...editForm, gateway_ip: e.target.value })} />
              <FormField label="VLAN number" type="number" value={editForm.vlan_number} onChange={(e) => setEditForm({ ...editForm, vlan_number: e.target.value })} />
              <FormField
                label="DHCP enabled"
                type="checkbox"
                checked={editForm.dhcp_enabled}
                onChange={(e) => setEditForm({ ...editForm, dhcp_enabled: e.target.checked })}
              />
            </div>
          </Modal>
          </div>
        </>
    </ToastProvider>
  );
}
