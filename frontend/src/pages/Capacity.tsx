import {useState} from "react";
import {Activity, GitCompareArrows, TrendingUp} from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Tabs} from "@/components/ui/Tabs";
import {Badge} from "@/components/ui/StatusDot";
import {FormField} from "@/components/ui/FormField";
import {Select} from "@/components/ui/Select";
import {DataTable, type Column} from "@/components/ui/DataTable";
import {MetricCard} from "@/components/charts/MetricCard";
import {Sparkline} from "@/components/charts/Charts";
import {useToast} from "@/components/ui/Toast";
import {LoadingBlock} from "@/components/ui/States";

interface Forecast {
  model: string;
  current: number;
  projected: number[];
  slope_per_period: number;
  r_squared: number;
  headroom_pct: number;
  breach_period: number | null;
  recommendations: string[];
}

interface Template {
  key: string;
  title: string;
  vendor: string;
  variables: string[];
  body: string;
}

interface Finding {
  path: string;
  actual: string | null;
  expected: string | null;
  risk: string;
}

interface Remediation {
  order: number;
  action: string;
  path: string;
  command: string;
  requires_approval: boolean;
}

const POINTS = [
  {period: 1, value: 35},
  {period: 2, value: 42},
  {period: 3, value: 51},
  {period: 4, value: 58},
  {period: 5, value: 67},
];

/** Capacity planning and configuration drift workbench. */
export default function Capacity() {
  const toast = useToast();
  const [tab, setTab] = useState("forecast");
  const [model, setModel] = useState("linear");
  const [horizon, setHorizon] = useState(8);
  const [threshold, setThreshold] = useState(100);
  const [forecast, setForecast] = useState<Forecast | null>(null);
  const [whatIf, setWhatIf] = useState<Record<string, number[]> | null>(null);
  const [actual, setActual] = useState('{"snmp.user":"old","ntp.server":"pool.ntp.org"}');
  const [desired, setDesired] = useState('{"snmp.user":"new","syslog.host":"log"}');
  const [drift, setDrift] = useState<{findings: Finding[]; remediation: Remediation[]} | null>(null);

  const templates = useAsync<Template[]>(
    () => api.get<Template[]>("/capacity/templates"),
    [tab],
  );

  const runForecast = async () => {
    try {
      const result = await api.post<Forecast>("/capacity/forecast", {
        points: POINTS,
        model,
        horizon,
        threshold,
      });
      setForecast(result);
      toast.success("Forecast generated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Forecast failed.");
    }
  };

  const runWhatIf = async () => {
    try {
      const result = await api.post<Record<string, number[]>>("/capacity/what-if", {
        values: forecast?.projected ?? POINTS.map((point) => point.value),
        scenarios: [
          {name: "optimised", multiplier: 0.8},
          {name: "growth", offset: 10},
        ],
      });
      setWhatIf(result);
      toast.success("Scenarios applied");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Scenario failed.");
    }
  };

  const runDrift = async () => {
    try {
      const result = await api.post<{findings: Finding[]; remediation: Remediation[]}>(
        "/capacity/drift",
        {actual: JSON.parse(actual), desired: JSON.parse(desired)},
      );
      setDrift(result);
      toast.success(`Found ${result.findings.length} drift item(s)`);
    } catch {
      toast.error("Provide valid JSON objects for both configurations.");
    }
  };

  const comparisonColumns: Column[] = [
    {key: "path", label: "Setting"},
    {key: "actual", label: "Actual", render: (value) => String(value ?? "—")},
    {key: "expected", label: "Desired", render: (value) => String(value ?? "—")},
    {
      key: "risk",
      label: "Risk",
      render: (value) => (
        <Badge tone={value === "high" ? "crit" : value === "low" ? "muted" : "warn"}>
          {String(value)}
        </Badge>
      ),
    },
  ];

  return (
    <>
      <div>
        <h1 className="text-lg font-semibold text-text">Capacity & configuration</h1>
        <p className="text-sm text-muted">Project utilisation trends and govern configuration drift.</p>
      </div>

      <Tabs
        items={[
          {id: "forecast", label: "Capacity forecast"},
          {id: "scenarios", label: "What-if"},
          {id: "templates", label: "Templates"},
          {id: "drift", label: "Config drift"},
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === "forecast" ? (
        <>
          <Panel title="Forecast parameters">
            <div className="grid gap-4 sm:grid-cols-3">
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">Growth model</p>
                <Select
                  options={[
                    {value: "linear", label: "Linear"},
                    {value: "exponential", label: "Exponential"},
                    {value: "seasonal", label: "Seasonal"},
                  ]}
                  value={model}
                  onChange={setModel}
                />
              </div>
              <FormField label="Horizon" type="number" min={1} max={52} value={horizon} onChange={(event) => setHorizon(Number(event.target.value))} />
              <FormField label="Threshold %" type="number" min={1} value={threshold} onChange={(event) => setThreshold(Number(event.target.value))} />
            </div>
            <div className="mt-4 flex justify-end">
              <Button variant="primary" onClick={() => void runForecast()}>
                <TrendingUp size={16} /> Forecast
              </Button>
            </div>
          </Panel>

          {forecast && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <MetricCard label="Current" value={`${forecast.current.toFixed(1)}%`} trend={forecast.projected} />
                <MetricCard label="Headroom" value={`${forecast.headroom_pct.toFixed(1)}%`} tone={forecast.headroom_pct < 15 ? "crit" : "ok"} />
                <MetricCard label="R²" value={forecast.r_squared.toFixed(2)} tone="accent" />
                <MetricCard label="Breach in" value={forecast.breach_period ? `${forecast.breach_period} periods` : "—"} tone="warn" />
              </div>
              <Panel title={`Projection (${forecast.model})`}>
                <div className="flex h-32 items-end gap-2">
                  {forecast.projected.map((value, index) => (
                    <div key={index} className="flex-1 rounded-t-sm bg-accent/60" style={{height: `${Math.min(100, value)}%`}} title={`Period ${index + 1}: ${value.toFixed(1)}%`} />
                  ))}
                </div>
                <div className="mt-3 flex items-center gap-3">
                  <Sparkline values={forecast.projected} />
                  <span className="text-xs text-muted">projected utilisation</span>
                </div>
                <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-muted">
                  {forecast.recommendations.map((item) => <li key={item}>{item}</li>)}
                </ul>
              </Panel>
            </>
          )}
        </>
      ) : tab === "scenarios" ? (
        <Panel title="What-if scenarios">
          <p className="mb-4 text-sm text-muted">Compare baseline projections against two deterministic adjustments.</p>
          <Button variant="primary" onClick={() => void runWhatIf()}>
            <GitCompareArrows size={16} /> Run scenarios
          </Button>
          {whatIf && (
            <div className="mt-4 space-y-3">
              {Object.entries(whatIf).map(([name, values]) => (
                <div key={name} className="rounded-control border border-line p-3">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-medium text-text">{name}</p>
                    <span className="np-mono text-xs text-muted">{values[values.length - 1]?.toFixed(1)}%</span>
                  </div>
                  <Sparkline values={values} tone={name === "growth" ? "warn" : "ok"} />
                </div>
              ))}
            </div>
          )}
        </Panel>
      ) : tab === "templates" ? (
        <Panel padded={false} title="Configuration templates">
          {templates.loading ? (
            <div className="p-4"><LoadingBlock rows={4} /></div>
          ) : (
            <ul className="divide-y divide-line/60">
              {(templates.data ?? []).map((template) => (
                <li key={template.key} className="px-4 py-3">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-medium text-text">{template.title}</p>
                    <Badge tone="info">{template.vendor}</Badge>
                  </div>
                  <p className="np-mono mt-2 whitespace-pre-wrap text-xs text-muted">{template.body}</p>
                  <p className="mt-2 text-xs text-muted">Variables: {template.variables.join(", ") || "none"}</p>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      ) : (
        <>
          <Panel title="Compare configurations">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">Actual</p>
                <textarea value={actual} onChange={(event) => setActual(event.target.value)} rows={5} className="np-mono w-full rounded-control border border-line bg-bg p-3 text-xs text-text" />
              </div>
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">Desired</p>
                <textarea value={desired} onChange={(event) => setDesired(event.target.value)} rows={5} className="np-mono w-full rounded-control border border-line bg-bg p-3 text-xs text-text" />
              </div>
            </div>
            <div className="mt-3 flex justify-end">
              <Button variant="primary" onClick={() => void runDrift()}>
                <Activity size={16} /> Detect drift
              </Button>
            </div>
          </Panel>
          {drift && (
            <>
              <Panel padded={false} title={`Drift findings (${drift.findings.length})`}>
                {drift.findings.length ? (
                  <DataTable columns={comparisonColumns} data={drift.findings as unknown as Record<string, unknown>[]} />
                ) : (
                  <p className="p-4 text-sm text-muted">Configurations match.</p>
                )}
              </Panel>
              <Panel padded={false} title="Remediation plan">
                <ol className="divide-y divide-line/60">
                  {drift.remediation.map((step) => (
                    <li key={step.order} className="flex items-center justify-between gap-3 px-4 py-3">
                      <div>
                        <p className="text-sm text-text">{step.order}. {step.action} — {step.path}</p>
                        <p className="np-mono text-xs text-muted">{step.command}</p>
                      </div>
                      {step.requires_approval && <Badge tone="crit">approval</Badge>}
                    </li>
                  ))}
                </ol>
              </Panel>
            </>
          )}
        </>
      )}
    </>
  );
}
