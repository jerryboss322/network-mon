import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatPercent } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";

interface Subnet {
  id: string;
  cidr: string;
  name: string;
  gateway_ip?: string | null;
  vlan_id?: string | null;
  total_hosts: number;
  allocated_count: number;
  utilization_pct: number;
  dhcp_enabled: boolean;
}

interface SubnetList {
  items: Subnet[];
  meta: { total: number };
}

function utilTone(pct: number): "ok" | "warn" | "crit" {
  if (pct >= 95) return "crit";
  if (pct >= 80) return "warn";
  return "ok";
}

/** IPAM subnet utilization overview. */
export default function Ipam() {
  const subnets = useAsync<SubnetList>(
    () => api.get("/subnets", { page_size: 50 }) as Promise<SubnetList>,
    [],
  );

  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="np-panel p-4">
          <p className="np-label">Subnets</p>
          <p className="np-mono text-xl font-semibold">{subnets.data?.meta.total ?? "—"}</p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">Allocated IPs</p>
          <p className="np-mono text-xl font-semibold">
            {subnets.data?.items.reduce((s, x) => s + x.allocated_count, 0) ?? "—"}
          </p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">Total hosts</p>
          <p className="np-mono text-xl font-semibold">
            {subnets.data?.items.reduce((s, x) => s + x.total_hosts, 0) ?? "—"}
          </p>
        </div>
        <div className="np-panel p-4">
          <p className="np-label">DHCP enabled</p>
          <p className="np-mono text-xl font-semibold">
            {subnets.data?.items.filter((s) => s.dhcp_enabled).length ?? "—"}
          </p>
        </div>
      </div>

      <Panel title="Subnets" subtitle={`${subnets.data?.items.length ?? 0} shown`} padded={false}>
        {subnets.loading ? (
          <div className="p-4"><LoadingBlock rows={8} /></div>
        ) : subnets.error ? (
          <ErrorState message={subnets.error} onRetry={subnets.reload} />
        ) : !subnets.data?.items.length ? (
          <EmptyState title="No subnets" description="Add a subnet to start tracking IP utilization." />
        ) : (
          <div className="np-scroll max-h-[560px] overflow-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 bg-surface/95 text-left text-xs text-muted">
                <tr className="border-b border-line">
                  <th className="px-4 py-2 font-medium">Subnet</th>
                  <th className="px-4 py-2 font-medium">Name</th>
                  <th className="px-4 py-2 font-medium">Gateway</th>
                  <th className="px-4 py-2 font-medium">Allocated</th>
                  <th className="px-4 py-2 font-medium">Utilization</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {subnets.data.items.map((s) => (
                  <tr key={s.id} className="hover:bg-raised/50">
                    <td className="np-mono px-4 py-2 text-xs">{s.cidr}</td>
                    <td className="px-4 py-2">{s.name}</td>
                    <td className="np-mono px-4 py-2 text-xs">{s.gateway_ip ?? "—"}</td>
                    <td className="np-mono px-4 py-2">
                      {s.allocated_count}/{s.total_hosts}
                    </td>
                    <td className="px-4 py-2">
                      <Badge tone={utilTone(s.utilization_pct)}>{formatPercent(s.utilization_pct)}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}