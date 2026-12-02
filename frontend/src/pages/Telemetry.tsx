import { useState } from "react";
import { api } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { formatPercent } from "@/lib/format";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { ErrorState, LoadingBlock } from "@/components/ui/States";
import { Gauge, TimeSeriesChart, type SeriesPoint } from "@/components/charts/Charts";

interface SeriesResponse {
  metric_name: string;
  bucket_count: number;
  point_count: number;
  points: SeriesPoint[];
}

interface StatusResponse {
  state: string;
  overall_availability_pct: number | null;
  degraded_device_count: number;
  degraded_devices: Array<{ device_id: string; avg_rtt_ms: number; avg_loss_pct: number }>;
}

interface MetricDef {
  name: string;
  category: string;
  unit: string;
}

const GRANULARITIES = ["1m", "5m", "15m", "1h", "1d"] as const;

/** Telemetry explorer: metric series chart, availability gauge, and catalog. */
export default function Telemetry() {
  const [metric, setMetric] = useState("snmp.cpu_pct");
  const [granularity, setGranularity] = useState<string>("1h");

  const metrics = useAsync<MetricDef[]>(() => api.get("/timeseries/metrics"), []);
  const series = useAsync<SeriesResponse>(
    () => api.get("/timeseries/series", { metric_name: metric, granularity }),
    [metric, granularity],
  );
  const status = useAsync<StatusResponse>(() => api.get("/timeseries/status"), []);

  const tone =
    status.data?.state === "operational" ? "ok" : status.data?.state === "outage" ? "crit" : "warn";

  return (
    <>
      <Panel
        title="Metric series"
        subtitle={series.data ? `${series.data.bucket_count} buckets` : undefined}
        actions={
          <div className="flex items-center gap-2">
            <select
              value={metric}
              onChange={(e) => setMetric(e.target.value)}
              className="h-8 rounded-control border border-line bg-bg/60 px-2 text-xs"
              aria-label="Metric"
            >
              {(metrics.data ?? [{ name: metric, category: "", unit: "" }]).map((m) => (
                <option key={m.name} value={m.name}>
                  {m.name}
                </option>
              ))}
            </select>
            <select
              value={granularity}
              onChange={(e) => setGranularity(e.target.value)}
              className="h-8 rounded-control border border-line bg-bg/60 px-2 text-xs"
              aria-label="Granularity"
            >
              {GRANULARITIES.map((g) => (
                <option key={g} value={g}>
                  {g}
                </option>
              ))}
            </select>
          </div>
        }
      >
        {series.loading ? (
          <LoadingBlock rows={5} />
        ) : series.error ? (
          <ErrorState message={series.error} onRetry={series.reload} />
        ) : (
          <TimeSeriesChart data={series.data?.points ?? []} unit={metrics.data?.find((m) => m.name === metric)?.unit} />
        )}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Fleet availability">
          {status.loading ? (
            <LoadingBlock rows={2} />
          ) : status.error ? (
            <ErrorState message={status.error} onRetry={status.reload} />
          ) : (
            <div className="flex flex-col items-center gap-3">
              <Gauge value={status.data?.overall_availability_pct ?? null} tone={tone} label={status.data?.state} />
              <p className="text-xs text-muted">
                {status.data?.degraded_device_count ?? 0} degraded device(s)
              </p>
            </div>
          )}
        </Panel>

        <Panel title="Degraded devices" className="lg:col-span-2" padded={false}>
          {status.loading ? (
            <div className="p-4"><LoadingBlock rows={3} /></div>
          ) : !status.data?.degraded_devices.length ? (
            <p className="p-6 text-center text-xs text-muted">All devices within SLO</p>
          ) : (
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-muted">
                <tr className="border-b border-line">
                  <th className="px-4 py-2 font-medium">Device</th>
                  <th className="px-4 py-2 font-medium">Avg RTT</th>
                  <th className="px-4 py-2 font-medium">Loss</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {status.data.degraded_devices.map((d) => (
                  <tr key={d.device_id} className="hover:bg-raised/50">
                    <td className="np-mono px-4 py-2 text-xs">{d.device_id.slice(0, 12)}</td>
                    <td className="px-4 py-2">{d.avg_rtt_ms} ms</td>
                    <td className="px-4 py-2"><Badge tone={d.avg_loss_pct > 5 ? "crit" : "warn"}>{formatPercent(d.avg_loss_pct)}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>
    </>
  );
}