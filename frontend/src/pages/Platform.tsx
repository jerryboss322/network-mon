import {useState} from "react";
import {KeyRound, Plug, RefreshCw, Trash2} from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Tabs} from "@/components/ui/Tabs";
import {Badge} from "@/components/ui/StatusDot";
import {FormField} from "@/components/ui/FormField";
import {DataTable, type Column} from "@/components/ui/DataTable";
import {useToast} from "@/components/ui/Toast";
import {EmptyState, ErrorState, LoadingBlock} from "@/components/ui/States";

interface Plugin {
  id: string;
  name: string;
  version: string;
  description: string;
  hooks: string[];
  permissions: string[];
  settings: Record<string, unknown>;
  enabled: boolean;
  invocation_count: number;
  last_error?: string | null;
}

interface Provider {
  key: string;
  label: string;
  issuer: string;
  authorization_url: string;
  token_url: string;
  scopes: string[];
}

interface AuthorizeResult {
  state: string;
  authorization_url: string;
}

/** Platform extensions: plugin registry and OIDC provider catalogue. */
export default function Platform() {
  const toast = useToast();
  const [tab, setTab] = useState("plugins");
  const [clientId, setClientId] = useState("netpulse-web");
  const [authorize, setAuthorize] = useState<AuthorizeResult | null>(null);
  const [form, setForm] = useState({name: "", version: "1.0.0", hooks: "on_event"});

  const plugins = useAsync<Plugin[]>(
    () => api.get<Plugin[]>("/plugins", {enabled_only: false}),
    [tab],
  );
  const providers = useAsync<Provider[]>(
    () => api.get<Provider[]>("/sso/providers", {client_id: clientId}),
    [clientId, tab],
  );

  const createPlugin = async () => {
    if (!/^[a-z][a-z0-9_.-]{2,}$/.test(form.name)) {
      toast.error("Use a lowercase dotted plugin name (e.g. acme.audit).");
      return;
    }
    try {
      await api.post("/plugins", {
        name: form.name,
        version: form.version,
        hooks: form.hooks.split(",").map((item) => item.trim()).filter(Boolean),
        settings: {api_token: "example-secret"},
      });
      toast.success("Plugin registered");
      plugins.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Registration failed.");
    }
  };

  const removePlugin = async (plugin: Plugin) => {
    try {
      await api.del(`/plugins/${plugin.name}`);
      toast.success(`Plugin '${plugin.name}' removed`);
      plugins.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Delete failed.");
    }
  };

  const togglePlugin = async (plugin: Plugin) => {
    try {
      await api.patch(`/plugins/${plugin.name}/enabled`, {enabled: !plugin.enabled});
      toast.success(`Plugin '${plugin.name}' ${plugin.enabled ? "paused" : "enabled"}`);
      plugins.reload();
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Update failed.");
    }
  };

  const startLogin = async (key: string) => {
    try {
      const result = await api.post<AuthorizeResult>("/sso/authorize", {
        provider_key: key,
        client_id: clientId,
        redirect_uri: `${window.location.origin}/auth/callback`,
      });
      setAuthorize(result);
      toast.success("Authorization URL generated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Authorization failed.");
    }
  };

  const pluginColumns: Column[] = [
    {key: "name", label: "Plugin"},
    {key: "version", label: "Version", render: (value) => <span className="np-mono">{String(value)}</span>},
    {
      key: "hooks",
      label: "Hooks",
      render: (value) => (Array.isArray(value) ? value as string[] : []).join(", "),
    },
    {
      key: "enabled",
      label: "State",
      render: (value) => <Badge tone={value ? "ok" : "muted"}>{value ? "enabled" : "paused"}</Badge>,
    },
    {key: "invocation_count", label: "Calls"},
    {
      key: "id",
      label: "",
      render: (_value, row) => {
        const plugin = row as unknown as Plugin;
        return (
          <div className="flex gap-1">
            <Button size="sm" onClick={() => void togglePlugin(plugin)}>
              <RefreshCw size={14} /> {plugin.enabled ? "Pause" : "Enable"}
            </Button>
            <Button size="sm" variant="danger" onClick={() => void removePlugin(plugin)}>
              <Trash2 size={14} />
            </Button>
          </div>
        );
      },
    },
  ];

  return (
    <>
      <div>
        <h1 className="text-lg font-semibold text-text">Platform</h1>
        <p className="text-sm text-muted">Manage extensions and external identity providers.</p>
      </div>

      <Tabs
        items={[
          {id: "plugins", label: "Plugins"},
          {id: "sso", label: "Identity providers"},
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === "plugins" ? (
        <>
          <Panel title="Register a plugin">
            <div className="grid gap-4 sm:grid-cols-3">
              <FormField label="Name" value={form.name} onChange={(event) => setForm({...form, name: event.target.value})} placeholder="acme.audit" />
              <FormField label="Version" value={form.version} onChange={(event) => setForm({...form, version: event.target.value})} />
              <FormField label="Hooks" value={form.hooks} onChange={(event) => setForm({...form, hooks: event.target.value})} hint="Comma separated" />
            </div>
            <div className="mt-4 flex justify-end">
              <Button variant="primary" onClick={() => void createPlugin()}>
                <Plug size={16} /> Register
              </Button>
            </div>
          </Panel>
          <Panel padded={false} title="Registry">
            {plugins.loading ? (
              <div className="p-4"><LoadingBlock rows={4} /></div>
            ) : plugins.error ? (
              <ErrorState message={plugins.error} onRetry={plugins.reload} />
            ) : !plugins.data?.length ? (
              <EmptyState title="No plugins" description="Register a plugin to extend the platform." />
            ) : (
              <DataTable
                columns={pluginColumns}
                data={plugins.data as unknown as Record<string, unknown>[]}
              />
            )}
          </Panel>
        </>
      ) : (
        <>
          <Panel title="OIDC client">
            <FormField label="Client ID" value={clientId} onChange={(event) => setClientId(event.target.value)} />
          </Panel>
          <Panel padded={false} title="Provider catalogue">
            {providers.loading ? (
              <div className="p-4"><LoadingBlock rows={4} /></div>
            ) : providers.error ? (
              <ErrorState message={providers.error} onRetry={providers.reload} />
            ) : !providers.data?.length ? (
              <EmptyState title="No providers" description="Configure an OIDC provider to enable SSO." />
            ) : (
              <ul className="divide-y divide-line/60">
                {providers.data.map((provider) => (
                  <li key={provider.key} className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <KeyRound size={15} className="text-muted" />
                        <p className="text-sm font-medium text-text">{provider.label}</p>
                        <span className="np-mono text-xs text-muted">{provider.key}</span>
                      </div>
                      <p className="mt-1 truncate text-xs text-muted">{provider.issuer}</p>
                    </div>
                    <Button size="sm" onClick={() => void startLogin(provider.key)}>
                      Authorize
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          {authorize && (
            <Panel title="Authorization URL">
              <a href={authorize.authorization_url} className="break-all text-xs text-accent hover:underline">
                {authorize.authorization_url}
              </a>
              <p className="mt-2 text-xs text-muted">State: <span className="np-mono">{authorize.state}</span></p>
            </Panel>
          )}
        </>
      )}
    </>
  );
}
