import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";

interface Device {
  id: string;
  hostname?: string;
  name?: string;
  management_ip?: string;
  vendor?: string;
  device_type?: string;
  status?: string;
}

/** CMDB device inventory. */
export default function Inventory() {
  const devices = useAsync<Device[]>(
    () => api.get("/devices", { page_size: 50 }) as Promise<Device[]>,
    [],
  );

  return (
    <Panel
      title="Device inventory"
      subtitle={devices.data ? `${devices.data.length} devices` : undefined}
      padded={false}
    >
      {devices.loading ? (
        <div className="p-4"><LoadingBlock rows={8} /></div>
      ) : devices.error ? (
        <ErrorState message={devices.error} onRetry={devices.reload} />
      ) : !devices.data?.length ? (
        <EmptyState title="No devices" description="Onboard your first device to begin monitoring." />
      ) : (
        <div className="np-scroll max-h-[560px] overflow-auto">
          <table className="w-full text-sm">
            <thead className="sticky top-0 bg-surface/95 text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className="px-4 py-2 font-medium">Hostname</th>
                <th className="px-4 py-2 font-medium">Management IP</th>
                <th className="px-4 py-2 font-medium">Vendor</th>
                <th className="px-4 py-2 font-medium">Type</th>
                <th className="px-4 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {devices.data.map((d) => (
                <tr key={d.id} className="hover:bg-raised/50">
                  <td className="px-4 py-2">{d.hostname ?? d.name ?? d.id.slice(0, 8)}</td>
                  <td className="np-mono px-4 py-2 text-xs">{d.management_ip ?? "—"}</td>
                  <td className="px-4 py-2">{d.vendor ?? "—"}</td>
                  <td className="px-4 py-2">{d.device_type ?? "—"}</td>
                  <td className="px-4 py-2"><Badge status={d.status}>{d.status ?? "unknown"}</Badge></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}