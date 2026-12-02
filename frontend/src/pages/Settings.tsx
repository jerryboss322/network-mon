import { useState } from "react";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";

/** Local operator preferences (persisted to localStorage). */
export default function Settings() {
  const [refresh, setRefresh] = useState<number>(() => {
    const saved = localStorage.getItem("netpulse.refresh");
    return saved ? Number(saved) : 30;
  });
  const [saved, setSaved] = useState(false);

  function onSave() {
    localStorage.setItem("netpulse.refresh", String(refresh));
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  return (
    <div className="max-w-2xl space-y-4">
      <Panel title="Console preferences">
        <div className="space-y-4">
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
          <div className="flex items-center justify-between gap-4 border-t border-line pt-4">
            <div>
              <p className="text-sm">Theme</p>
              <p className="text-xs text-muted">Fiber &amp; Phosphor (dark NOC console).</p>
            </div>
            <span className="np-mono text-xs text-muted">dark</span>
          </div>
          <div className="flex justify-end">
            <Button variant="primary" onClick={onSave}>
              {saved ? "Saved" : "Save changes"}
            </Button>
          </div>
        </div>
      </Panel>
    </div>
  );
}