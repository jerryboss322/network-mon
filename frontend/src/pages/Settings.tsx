import { useCallback, useState } from "react";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { Badge } from "@/components/ui/StatusDot";

/** Operator console settings: preferences, organization, profile, notifications, and appearance. */
export default function Settings() {
  const [refresh, setRefresh] = useState<number>(() => {
    const saved = localStorage.getItem("netpulse.refresh");
    return saved ? Number(saved) : 30;
  });
  const [theme, setTheme] = useState("dark");
  const [timezone, setTimezone] = useState("UTC");
  const [density, setDensity] = useState("comfortable");
  const [notifyEmail, setNotifyEmail] = useState(true);
  const [notifySlack, setNotifySlack] = useState(false);
  const [saved, setSaved] = useState(false);

  const onSave = useCallback(() => {
    localStorage.setItem("netpulse.refresh", String(refresh));
    localStorage.setItem("netpulse.theme", theme);
    localStorage.setItem("netpulse.timezone", timezone);
    localStorage.setItem("netpulse.density", density);
    localStorage.setItem("netpulse.notifyEmail", String(notifyEmail));
    localStorage.setItem("netpulse.notifySlack", String(notifySlack));
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }, [refresh, theme, timezone, density, notifyEmail, notifySlack]);

  const tiers = [
    { value: "standard", label: "Standard" },
    { value: "professional", label: "Professional" },
    { value: "enterprise", label: "Enterprise" },
  ];

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-text">Settings</h1>
        <p className="text-sm text-muted">
          Configure console preferences, organization details, and notification routing.
        </p>
      </div>

      {/* Console preferences */}
      <Panel title="Console preferences">
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm">Auto-refresh interval</p>
                <p className="text-xs text-muted">How often live views poll for new data.</p>
              </div>
              <select
                value={refresh}
                onChange={(e) => setRefresh(Number(e.target.value))}
                className="h-10 rounded-control border border-line bg-bg/60 px-3 text-sm"
              >
                <option value={15}>15 seconds</option>
                <option value={30}>30 seconds</option>
                <option value={60}>60 seconds</option>
                <option value={120}>2 minutes</option>
              </select>
            </div>
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm">Theme</p>
                <p className="text-xs text-muted">Fiber &amp; Phosphor dark NOC console.</p>
              </div>
              <Select
                options={[
                  { value: "dark", label: "Dark (default)" },
                  { value: "light", label: "Light" },
                ]}
                value={theme}
                onChange={setTheme}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm">Timezone</p>
                <p className="text-xs text-muted">Used for timestamps and scheduled reports.</p>
              </div>
              <Input
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                placeholder="UTC"
                className="w-48"
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm">Row density</p>
                <p className="text-xs text-muted">Compactness of tables and lists.</p>
              </div>
              <Select
                options={[
                  { value: "comfortable", label: "Comfortable" },
                  { value: "compact", label: "Compact" },
                ]}
                value={density}
                onChange={setDensity}
              />
            </div>
          </div>
          <div className="flex justify-end">
            <Button variant="primary" onClick={onSave} loading={saved}>
              {saved ? "Saved" : "Save changes"}
            </Button>
          </div>
        </div>
      </Panel>

      {/* Organization */}
      <Panel title="Organization">
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Organization name</p>
              <p className="text-xs text-muted">Display name shown in the console header.</p>
            </div>
            <Input value="NetPulse Demo" disabled className="opacity-50" />
          </div>
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Plan tier</p>
              <p className="text-xs text-muted">Current subscription tier.</p>
            </div>
            <Select
              options={tiers}
              value="enterprise"
              disabled
              className="w-64"
            />
          </div>
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Device quota</p>
              <p className="text-xs text-muted">Managed devices under your organization limit.</p>
            </div>
            <span className="np-mono text-xs text-muted">1,250 of 2,000 used</span>
          </div>
        </div>
      </Panel>

      {/* User profile */}
      <Panel title="User profile">
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-muted">Full name</label>
              <Input value="Demo Operator" disabled className="opacity-50" />
            </div>
            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-muted">Email</label>
              <Input value="demo@example.com" type="email" disabled className="opacity-50" />
            </div>
            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-muted">Role</label>
              <span className="np-mono text-xs text-muted">Operator</span>
            </div>
            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-muted">MFA</label>
              <Badge tone="ok">Enabled</Badge>
            </div>
          </div>
        </div>
      </Panel>

      {/* Notifications */}
      <Panel title="Notifications">
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Email alerts</p>
              <p className="text-xs text-muted">Receive alert notifications by email.</p>
            </div>
            <input type="checkbox" checked={notifyEmail} onChange={(e)=>setNotifyEmail(e.target.checked)} className="rounded-control border border-line bg-bg text-accent focus:ring-accent focus:ring-1" />
          </div>
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Slack alerts</p>
              <p className="text-xs text-muted">Route critical alerts to a Slack channel.</p>
            </div>
            <input type="checkbox" checked={notifySlack} onChange={(e)=>setNotifySlack(e.target.checked)} className="rounded-control border border-line bg-bg text-accent focus:ring-accent focus:ring-1" />
          </div>
          <div className="flex justify-end">
            <Button variant="primary" onClick={onSave} loading={saved}>
              {saved ? "Saved" : "Save changes"}
            </Button>
          </div>
        </div>
      </Panel>

      {/* Appearance */}
      <Panel title="Appearance">
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Accent color</p>
              <p className="text-xs text-muted">Primary highlight color across the console.</p>
            </div>
            <div className="flex gap-2">
              {["#22d3ee", "#34d399", "#f472b6", "#a78bfa"].map((color) => (
                <button
                  key={color}
                  onClick={() => setTheme(color.startsWith("#22d3ee") ? "dark" : "dark")}
                  className={`w-8 h-8 rounded-full border border-line shadow-sm ${color.startsWith("#22d3ee") ? "ring-2 ring-accent" : ""} ${color}`}
                />
              ))}
            </div>
          </div>
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-sm">Compact mode</p>
              <p className="text-xs text-muted">Reduce spacing for higher information density.</p>
            </div>
            <input type="checkbox" checked={density === "compact"} onChange={()=>setDensity("compact")} className="rounded-control border border-line bg-bg text-accent focus:ring-accent focus:ring-1" />
          </div>
        </div>
      </Panel>
    </div>
  );
}
