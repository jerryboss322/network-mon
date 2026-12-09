import { useCallback, useMemo, useState } from "react";
import { Plus, Edit3, Filter, Search, Lock } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { DataTable, type Column } from "@/components/ui/DataTable";
import { Modal } from "@/components/ui/Modal";
import { FormField } from "@/components/ui/FormField";
import { ToastProvider, useToast } from "@/components/ui/Toast";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { Badge } from "@/components/ui/StatusDot";

interface UserItem {
  id: string;
  email: string;
  username: string;
  full_name: string;
  role: string;
  is_active: boolean;
  is_verified: boolean;
  mfa_enabled: boolean;
  last_login_at?: string | null;
  failed_login_attempts: number;
  locked_until?: string | null;
}

interface UserList {
  items: UserItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

interface CreateUserRequest {
  email: string;
  username: string;
  full_name: string;
  password: string;
  role: string;
  is_active: boolean;
}

interface UpdateUserRequest {
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
}

const ROLES = ["viewer", "operator", "admin", "owner"] as const;

/** Organization administration: manage users, roles, and account state. */
export default function Administration() {
  const toast = useToast();
  const [openCreate, setOpenCreate] = useState(false);
  const [openEdit, setOpenEdit] = useState(false);
  const [editing, setEditing] = useState<UserItem | null>(null);
  const [createForm, setCreateForm] = useState<CreateUserRequest>({
    email: "",
    username: "",
    full_name: "",
    password: "",
    role: "operator",
    is_active: true,
  });
  const [editForm, setEditForm] = useState<UpdateUserRequest>({
    email: "",
    full_name: "",
    role: "operator",
    is_active: true,
  });
  const [filterRole, setFilterRole] = useState<string>("");
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [search, setSearch] = useState<string>("");
  const [lockedOnly, setLockedOnly] = useState(false);

  const users = useAsync<UserList>(
    () =>
      api.get<UserList>("/users", {
        page_size: 100,
        q: search || undefined,
        role: filterRole || undefined,
        is_active: filterStatus === "active" ? true : filterStatus === "inactive" ? undefined : undefined,
      }),
    [filterRole, filterStatus, search],
  );

  const { reload } = users;

  const items = useMemo(() => {
    const list = users.data?.items ?? [];
    return list.filter((u) => (lockedOnly ? u.locked_until != null : true));
  }, [users.data?.items, lockedOnly]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { active: 0, inactive: 0, locked: 0 };
    for (const u of users.data?.items ?? []) {
      if (u.locked_until) c.locked += 1;
      else if (u.is_active) c.active += 1;
      else c.inactive += 1;
    }
    return c;
  }, [users.data?.items]);

  const handleCreate = useCallback(async () => {
    try {
      await api.post<UserItem>("/users", createForm);
      setOpenCreate(false);
      setCreateForm({ email: "", username: "", full_name: "", password: "", role: "operator", is_active: true });
      reload();
      toast.success("User created");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Create failed.");
    }
  }, [createForm, reload, toast]);

  const handleUpdate = useCallback(async () => {
    if (!editing) return;
    try {
      await api.patch(`/users/${editing.id}`, editForm);
      setOpenEdit(false);
      setEditing(null);
      reload();
      toast.success("User updated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Update failed.");
    }
  }, [editing, editForm, reload, toast]);

  const handleUnlock = useCallback(async (id: string) => {
    try {
      await api.post(`/users/${id}/unlock`);
      reload();
      toast.success("Account unlocked");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Unlock failed.");
    }
  }, [reload, toast]);

  const columns: Column[] = useMemo(
    () => [
      {
        key: "full_name",
        label: "Name",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm">{String(value)}</span>,
      },
      {
        key: "email",
        label: "Email",
        sortable: true,
        render: (value: unknown) => <span className="np-mono text-sm text-muted">{String(value)}</span>,
      },
      {
        key: "role",
        label: "Role",
        sortable: true,
        render: (value: unknown) => <Badge tone="info">{String(value).toUpperCase()}</Badge>,
      },
      {
        key: "is_active",
        label: "State",
        sortable: true,
        render: (value: unknown, row: Record<string, unknown>) => {
          if (row.locked_until) return <Badge tone="crit">Locked</Badge>;
          return value ? <Badge tone="ok">Active</Badge> : <Badge tone="muted">Inactive</Badge>;
        },
      },
      {
        key: "mfa_enabled",
        label: "MFA",
        sortable: true,
        render: (value: unknown) => (
          <Badge tone={value ? "ok" : "warn"}>{value ? "enabled" : "not set"}</Badge>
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
                setEditing(row as unknown as UserItem);
                setOpenEdit(true);
              }}
            >
              <Edit3 size={14} /> Edit
            </Button>
            {row.locked_until != null && (
              <Button variant="secondary" size="sm" onClick={() => handleUnlock(String(row["id"]))}>
                <Lock size={14} /> Unlock
              </Button>
            )}
          </div>
        ),
      },
    ],
    [handleUnlock],
  );

  return (
    <ToastProvider>
      <>
        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-semibold text-text">Administration</h1>
              <p className="text-sm text-muted">
                Manage organization users, roles, and account state.
              </p>
            </div>
            <Button variant="primary" onClick={() => setOpenCreate(true)}>
              <Plus size={16} /> Add user
            </Button>
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            <div className="np-panel p-4">
              <p className="np-label">Total users</p>
              <p className="np-mono text-xl font-semibold">{items.length}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Active</p>
              <p className="np-mono text-xl font-semibold">{counts.active}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">Locked</p>
              <p className="np-mono text-xl font-semibold">{counts.locked}</p>
            </div>
            <div className="np-panel p-4">
              <p className="np-label">MFA enabled</p>
              <p className="np-mono text-xl font-semibold">
                {users.data?.items.filter((u) => u.mfa_enabled).length}
              </p>
            </div>
          </div>

          <div className="np-panel">
            <div className="flex flex-col sm:flex-row sm:items-end gap-3">
              <div className="flex items-center gap-2">
                <Search size={16} className="h-4 w-4 text-muted" />
                <Input
                  placeholder="Search email, username, name…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="w-80"
                />
              </div>
              <div className="flex items-center gap-2">
                <Filter size={16} className="h-4 w-4 text-muted" />
                <Select
                  options={ROLES.map((r) => ({ value: r, label: r.charAt(0).toUpperCase() + r.slice(1) }))}
                  value={filterRole || undefined}
                  placeholder="Role"
                  onChange={setFilterRole}
                />
                <Select
                  options={[
                    { value: "", label: "Status" },
                    { value: "active", label: "Active" },
                    { value: "inactive", label: "Inactive" },
                  ]}
                  value={filterStatus || undefined}
                  placeholder="Status"
                  onChange={setFilterStatus}
                />
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setLockedOnly((v) => !v)}
              >
                <Lock size={14} /> Locked only
              </Button>
              <Button variant="secondary" size="sm" onClick={() => users.reload()}>
                Refresh
              </Button>
            </div>

            <div className="mt-4">
              {users.loading ? (
                <div className="p-4"><LoadingBlock rows={6} /></div>
              ) : users.error ? (
                <ErrorState message={users.error} onRetry={users.reload} />
              ) : items.length === 0 ? (
                <EmptyState
                  title="No users match"
                  description="Clear a filter or add your first user."
                  action={<Button variant="secondary" onClick={() => setOpenCreate(true)}>Add user</Button>}
                />
              ) : (
                <div className="np-scroll max-h-[640px] overflow-auto">
                  <DataTable columns={columns} data={items as unknown as Record<string, unknown>[]} pageSize={25} />
                </div>
              )}
            </div>
          </div>

          <Modal
            open={openCreate}
            onClose={() => setOpenCreate(false)}
            title="Add user"
            description="Invite a new user to the organization."
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenCreate(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleCreate} loading={users.loading}>
                  Create user
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Email" type="email" required value={createForm.email} onChange={(e) => setCreateForm({ ...createForm, email: e.target.value })} />
              <FormField label="Username" required value={createForm.username} onChange={(e) => setCreateForm({ ...createForm, username: e.target.value })} />
              <FormField label="Full name" required value={createForm.full_name} onChange={(e) => setCreateForm({ ...createForm, full_name: e.target.value })} />
              <FormField label="Password" type="password" required value={createForm.password} onChange={(e) => setCreateForm({ ...createForm, password: e.target.value })} />
              <FormField label="Role" value={createForm.role} onChange={(e) => setCreateForm({ ...createForm, role: e.target.value })} />
              <FormField label="Active" type="checkbox" checked={createForm.is_active} onChange={(e) => setCreateForm({ ...createForm, is_active: e.target.checked })} />
            </div>
          </Modal>

          <Modal
            open={openEdit}
            onClose={() => setOpenEdit(false)}
            title="Edit user"
            description={editing ? `Update settings for ${editing.email}.` : undefined}
            footer={
              <>
                <Button variant="secondary" size="sm" onClick={() => setOpenEdit(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={handleUpdate} loading={users.loading}>
                  Save changes
                </Button>
              </>
            }
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Email" type="email" required value={editForm.email} onChange={(e) => setEditForm({ ...editForm, email: e.target.value })} />
              <FormField label="Full name" required value={editForm.full_name} onChange={(e) => setEditForm({ ...editForm, full_name: e.target.value })} />
              <FormField label="Role" value={editForm.role} onChange={(e) => setEditForm({ ...editForm, role: e.target.value })} />
              <FormField label="Active" type="checkbox" checked={editForm.is_active} onChange={(e) => setEditForm({ ...editForm, is_active: e.target.checked })} />
            </div>
          </Modal>
          </div>
        </>
    </ToastProvider>
  );
}
