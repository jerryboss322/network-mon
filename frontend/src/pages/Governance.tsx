import {useState} from "react";
import {ShieldAlert, ShieldCheck} from "lucide-react";
import {api, ApiError} from "@/lib/api";
import {useAsync} from "@/lib/useAsync";
import {Panel} from "@/components/ui/Panel";
import {Button} from "@/components/ui/Button";
import {Tabs} from "@/components/ui/Tabs";
import {FormField} from "@/components/ui/FormField";
import {Select} from "@/components/ui/Select";
import {Badge} from "@/components/ui/StatusDot";
import {DataTable, type Column} from "@/components/ui/DataTable";
import {useToast} from "@/components/ui/Toast";
import {ErrorState, LoadingBlock} from "@/components/ui/States";

interface Decision {
  subject: string;
  role: string;
  permission: string;
  allowed: boolean;
  source: string;
  risk: string;
}

interface Finding {
  subject: string;
  kind: string;
  severity: string;
  detail: string;
}

interface AuditStat {
  actor: string;
  action: string;
  count: number;
  risk: string;
}

interface AuditSummary {
  total: number;
  high_risk_events: number;
  by_action: Record<string, number>;
  actors: AuditStat[];
  suspicious: AuditStat[];
}

const ROLES = ["VIEWER", "SRE_OPERATOR", "NETOPS_ENGINEER", "SECURITY_AUDITOR", "ORG_ADMIN", "SUPER_ADMIN"];
const PERMISSIONS = [
  "devices:read",
  "devices:execute_commands",
  "admin:vault_rotate",
  "alerts:update",
  "incidents:resolve",
  "org:manage_roles",
];

/** Governance workbench: policy simulation, access review and audit analytics. */
export default function Governance() {
  const toast = useToast();
  const [tab, setTab] = useState("policies");
  const [subject, setSubject] = useState("operator");
  const [role, setRole] = useState("VIEWER");
  const [permission, setPermission] = useState("devices:read");
  const [decision, setDecision] = useState<Decision | null>(null);
  const [reviewBusy, setReviewBusy] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [audit, setAudit] = useState<AuditSummary | null>(null);
  const [events, setEvents] = useState(
    '[{"actor_email":"alice@example.com","action":"delete"}]',
  );

  const policies = useAsync<Decision[]>(
    () => api.get<Decision[]>("/governance/policies/review", {subject, role}).catch(() => []),
    [subject, role, tab],
  );

  const evaluate = async () => {
    try {
      const result = await api.post<Decision>("/governance/policies/evaluate", {
        subject,
        role,
        permission,
      });
      setDecision(result);
      toast.success("Policy evaluated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Evaluation failed.");
    }
  };

  const runReview = async () => {
    setReviewBusy(true);
    try {
      const result = await api.post<Finding[]>("/governance/access-review", {
        subjects: [
          {
            email: "admin@example.com",
            role: "ORG_ADMIN",
            permissions: ["admin:vault_rotate", "devices:read"],
            last_active_at: new Date(Date.now() - 120 * 86_400_000).toISOString(),
          },
        ],
        stale_after_days: 90,
      });
      setFindings(result);
      toast.success(`Access review found ${result.length} issue(s)`);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Review failed.");
    } finally {
      setReviewBusy(false);
    }
  };

  const analyse = async () => {
    try {
      const parsed: unknown = JSON.parse(events);
      const result = await api.post<AuditSummary>("/governance/audit-analysis", {
        events: Array.isArray(parsed) ? parsed : [],
      });
      setAudit(result);
      toast.success("Audit events analysed");
    } catch {
      toast.error("Provide a valid JSON array of audit events.");
    }
  };

  const decisionColumns: Column[] = [
    {key: "permission", label: "Permission"},
    {key: "source", label: "Source"},
    {
      key: "allowed",
      label: "Allowed",
      render: (value) => (
        <Badge tone={value ? "ok" : "crit"}>{value ? "yes" : "no"}</Badge>
      ),
    },
    {key: "risk", label: "Risk"},
  ];

  return (
    <>
      <div>
        <h1 className="text-lg font-semibold text-text">Governance</h1>
        <p className="text-sm text-muted">
          Simulate access policies and review audit activity before changes ship.
        </p>
      </div>

      <Tabs
        items={[
          {id: "policies", label: "Policy simulator"},
          {id: "access", label: "Access review"},
          {id: "audit", label: "Audit analytics"},
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === "policies" ? (
        <>
          <Panel title="Evaluate a permission">
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField label="Subject" value={subject} onChange={(event) => setSubject(event.target.value)} />
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">Role</p>
                <Select options={ROLES.map((value) => ({value, label: value}))} value={role} onChange={setRole} />
              </div>
              <div className="sm:col-span-2">
                <p className="mb-1.5 text-xs font-medium text-muted">Permission</p>
                <Select
                  options={PERMISSIONS.map((value) => ({value, label: value}))}
                  value={permission}
                  onChange={setPermission}
                />
              </div>
            </div>
            <div className="mt-4 flex justify-end">
              <Button variant="primary" onClick={() => void evaluate()}>
                <ShieldCheck size={16} /> Evaluate
              </Button>
            </div>
            {decision && (
              <div className="mt-4 rounded-control border border-line bg-raised/40 p-3 text-sm">
                <span className="np-mono">{decision.permission}</span> is{" "}
                <Badge tone={decision.allowed ? "ok" : "crit"}>
                  {decision.allowed ? "allowed" : "denied"}
                </Badge>{" "}
                via <span className="text-muted">{decision.source}</span>
              </div>
            )}
          </Panel>
          <Panel padded={false} title={`Effective permissions for ${subject}`}>
            {policies.loading ? (
              <div className="p-4"><LoadingBlock rows={4} /></div>
            ) : policies.error ? (
              <ErrorState message={policies.error} onRetry={policies.reload} />
            ) : (
              <DataTable columns={decisionColumns} data={(policies.data ?? []) as unknown as Record<string, unknown>[]} pageSize={20} />
            )}
          </Panel>
        </>
      ) : tab === "access" ? (
        <Panel title="Access review">
          <p className="mb-4 text-sm text-muted">
            Runs a deterministic review against a sample subject with stale access and
            sensitive permissions.
          </p>
          <Button variant="primary" loading={reviewBusy} onClick={() => void runReview()}>
            <ShieldAlert size={16} /> Run review
          </Button>
          {findings.length > 0 && (
            <ul className="mt-4 divide-y divide-line/60">
              {findings.map((finding, index) => (
                <li key={`${finding.kind}-${index}`} className="flex items-center justify-between gap-3 py-2">
                  <div>
                    <p className="text-sm text-text">{finding.subject}</p>
                    <p className="text-xs text-muted">{finding.detail}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted">{finding.kind.replace("_", " ")}</span>
                    <Badge tone={finding.severity === "high" ? "crit" : "warn"}>{finding.severity}</Badge>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      ) : (
        <Panel title="Audit event analysis">
          <p className="mb-2 text-sm text-muted">Paste a JSON array of audit events to score risk.</p>
          <textarea
            value={events}
            onChange={(event) => setEvents(event.target.value)}
            rows={5}
            className="np-mono w-full rounded-control border border-line bg-bg p-3 text-xs text-text focus:border-accent focus:outline-none"
          />
          <div className="mt-3 flex justify-end">
            <Button variant="primary" onClick={() => void analyse()}>Analyse</Button>
          </div>
          {audit && (
            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="np-panel p-3"><p className="np-label">Events</p><p className="np-mono text-xl">{audit.total}</p></div>
              <div className="np-panel p-3"><p className="np-label">High risk</p><p className="np-mono text-xl">{audit.high_risk_events}</p></div>
              <div className="np-panel p-3"><p className="np-label">Actors</p><p className="np-mono text-xl">{audit.actors.length}</p></div>
              <div className="np-panel p-3"><p className="np-label">Suspicious</p><p className="np-mono text-xl">{audit.suspicious.length}</p></div>
            </div>
          )}
          {audit && audit.actors.length > 0 && (
            <div className="mt-4">
              <DataTable
                columns={[
                  {key: "actor", label: "Actor"},
                  {key: "action", label: "Action"},
                  {key: "count", label: "Count"},
                  {key: "risk", label: "Risk"},
                ]}
                data={audit.actors as unknown as Record<string, unknown>[]}
              />
            </div>
          )}
        </Panel>
      )}
    </>
  );
}
