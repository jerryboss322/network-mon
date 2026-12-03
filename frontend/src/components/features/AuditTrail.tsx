import { useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Clock3,
  Download,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAsync } from "@/lib/useAsync";
import { Button, FormField, Panel, Select, StatusDot } from "@/components/ui";
import { Badge } from "@/components/ui/StatusDot";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/ui/States";
import { formatDateTime, formatNumber, formatRelativeTime } from "@/lib/format";
import { cn } from "@/lib/cn";

interface PolicyDecision {
  subject: string;
  role: string;
  permission: string;
  allowed: boolean;
  source: string;
  risk: string;
}

interface AuditActor {
  actor: string;
  action: string;
  count: number;
  risk: string;
}

interface AuditSummary {
  total: number;
  high_risk_events: number;
  by_action: Record<string, number>;
  actors: AuditActor[];
  suspicious: AuditActor[];
}

type SortKey = "subject" | "role" | "permission" | "risk";

export interface AuditTrailProps {
  initialSubject?: string;
  initialRole?: string;
  pageSize?: number;
  onSelectDecision?: (decision: PolicyDecision) => void;
}

const RISK_OPTIONS = [
  { value: "", label: "Any risk" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "critical", label: "Critical" },
];

const ROLE_OPTIONS = [
  { value: "", label: "Any role" },
  { value: "VIEWER", label: "VIEWER" },
  { value: "SRE_OPERATOR", label: "SRE_OPERATOR" },
  { value: "NETOPS_ENGINEER", label: "NETOPS_ENGINEER" },
  { value: "SECURITY_AUDITOR", label: "SECURITY_AUDITOR" },
  { value: "ORG_ADMIN", label: "ORG_ADMIN" },
];

function riskTone(risk: string): "ok" | "warn" | "crit" | "info" | "muted" {
  const value = risk.toLowerCase();
  if (value === "critical") return "crit";
  if (value === "high") return "warn";
  if (value === "medium") return "info";
  if (value === "low") return "ok";
  return "muted";
}

function matchesQuery(decision: PolicyDecision, query: string): boolean {
  if (!query) return true;
  const needle = query.toLowerCase();
  return [decision.subject, decision.role, decision.permission, decision.source, decision.risk]
    .some((field) => field.toLowerCase().includes(needle));
}

function toCsv(decisions: PolicyDecision[]): string {
  const header = "subject,role,permission,allowed,source,risk";
  const rows = decisions.map((d) =>
    [
      d.subject,
      d.role,
      d.permission,
      String(d.allowed),
      d.source,
      d.risk,
    ]
      .map((value) => `"${value.replace(/"/g, '""')}"`)
      .join(","),
  );
  return [header, ...rows].join("\n");
}

/** Governance audit trail: filtered policy decisions plus server-side event analysis. */
export default function AuditTrail({
  initialSubject = "",
  initialRole = "",
  pageSize = 8,
  onSelectDecision,
}: AuditTrailProps) {
  const [subject, setSubject] = useState(initialSubject);
  const [role, setRole] = useState(initialRole);
  const [risk, setRisk] = useState("");
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("subject");
  const [sortDesc, setSortDesc] = useState(false);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<PolicyDecision | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [eventsJson, setEventsJson] = useState(
    '[{"actor":"alice@example.com","action":"delete","risk":"high"}]',
  );
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [analysing, setAnalysing] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const trail = useAsync<PolicyDecision[]>(
    () =>
      api
        .get<PolicyDecision[]>("/governance/policies/review", { subject, role })
        .then((result) => (Array.isArray(result) ? result : [])),
    [subject, role],
  );

  const decisions = useMemo(() => trail.data ?? [], [trail.data]);

  const filtered = useMemo(() => {
    const rows = decisions.filter(
      (decision) =>
        (!risk || decision.risk.toLowerCase() === risk) &&
        matchesQuery(decision, query.trim()),
    );
    return [...rows].sort((a, b) => {
      const left = String(a[sortKey]).toLowerCase();
      const right = String(b[sortKey]).toLowerCase();
      const comparison = left < right ? -1 : left > right ? 1 : 0;
      return sortDesc ? -comparison : comparison;
    });
  }, [decisions, risk, query, sortKey, sortDesc]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / Math.max(1, pageSize)));
  const currentPage = Math.min(page, pageCount);
  const visible = filtered.slice(
    (currentPage - 1) * pageSize,
    currentPage * pageSize,
  );

  const stats = useMemo(() => {
    const allowed = decisions.filter((d) => d.allowed).length;
    const denied = decisions.length - allowed;
    const highRisk = decisions.filter((d) =>
      ["high", "critical"].includes(d.risk.toLowerCase()),
    ).length;
    const roles = new Set(decisions.map((d) => d.role)).size;
    return { allowed, denied, highRisk, roles };
  }, [decisions]);

  const toggleSort = (key: SortKey) => {
    if (key === sortKey) setSortDesc((value) => !value);
    else {
      setSortKey(key);
      setSortDesc(false);
    }
  };

  const changePage = (next: number) => {
    setPage(Math.min(pageCount, Math.max(1, next)));
  };

  const runAnalysis = async () => {
    setAnalysing(true);
    setAnalysisError(null);
    try {
      const parsed: unknown = JSON.parse(eventsJson);
      if (!Array.isArray(parsed)) throw new Error("Events must be a JSON array");
      const result = await api.post<AuditSummary>("/governance/audit-analysis", {
        events: parsed,
      });
      setSummary(result);
      setNotice(`Analysed ${formatNumber(result.total)} audit events.`);
    } catch (error) {
      setAnalysisError(
        error instanceof ApiError
          ? error.message
          : error instanceof Error
            ? error.message
            : "Could not analyse these events.",
      );
      setSummary(null);
    } finally {
      setAnalysing(false);
    }
  };

  const exportCsv = () => {
    if (!filtered.length) {
      setNotice("Nothing to export for the current filters.");
      return;
    }
    const csv = toCsv(filtered);
    if (typeof URL.createObjectURL === "function") {
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "audit-trail.csv";
      anchor.click();
      URL.revokeObjectURL(url);
    }
    setNotice(`Exported ${formatNumber(filtered.length)} decision(s) as CSV.`);
  };

  const openDecision = (decision: PolicyDecision) => {
    setSelected(decision);
    onSelectDecision?.(decision);
  };

  const sortHeader = (key: SortKey, label: string) => (
    <button
      type="button"
      onClick={() => toggleSort(key)}
      className="inline-flex items-center gap-1 text-xs font-medium text-muted hover:text-text"
    >
      {label}
      {sortKey === key && (
        <ChevronDown
          size={12}
          className={cn("transition", sortDesc && "rotate-180")}
        />
      )}
    </button>
  );

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-text">Audit trail</h2>
          <p className="mt-0.5 text-xs text-muted">
            Trace access decisions and analyse raw activity for risky patterns.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={() => void trail.reload()}>
            <RefreshCw size={14} /> Refresh
          </Button>
          <Button size="sm" variant="primary" onClick={exportCsv}>
            <Download size={14} /> Export CSV
          </Button>
        </div>
      </header>

      {notice && (
        <div
          role="status"
          className="flex items-center justify-between rounded-control border border-info/30 bg-info/10 px-3 py-2 text-xs text-info"
        >
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} aria-label="Dismiss notice">
            ×
          </button>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[
          {
            label: "Decisions loaded",
            value: formatNumber(decisions.length),
            icon: <Activity size={16} />,
            tone: "info" as const,
          },
          {
            label: "Allowed",
            value: formatNumber(stats.allowed),
            icon: <ShieldCheck size={16} />,
            tone: "ok" as const,
          },
          {
            label: "Denied",
            value: formatNumber(stats.denied),
            icon: <ShieldAlert size={16} />,
            tone: "crit" as const,
          },
          {
            label: "High risk",
            value: formatNumber(stats.highRisk),
            icon: <Clock3 size={16} />,
            tone: "warn" as const,
          },
        ].map((card) => (
          <div
            key={card.label}
            className="flex items-center justify-between rounded-panel border border-line bg-surface px-4 py-3"
          >
            <div>
              <p className="text-xs text-muted">{card.label}</p>
              <p className="np-mono mt-1 text-lg text-text">{card.value}</p>
            </div>
            <span className={cn("text-muted", `text-${card.tone}`)}>{card.icon}</span>
          </div>
        ))}
      </div>

      <Panel
        title="Filters"
        subtitle={`${formatNumber(filtered.length)} of ${formatNumber(decisions.length)} decisions`}
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <FormField
            label="Subject"
            value={subject}
            placeholder="operator"
            onChange={(event) => {
              setSubject(event.target.value);
              setPage(1);
            }}
          />
          <div>
            <p className="mb-1.5 text-xs font-medium text-muted">Role</p>
            <Select
              options={ROLE_OPTIONS}
              value={role}
              onChange={(value) => {
                setRole(value);
                setPage(1);
              }}
            />
          </div>
          <div>
            <p className="mb-1.5 text-xs font-medium text-muted">Risk</p>
            <Select
              options={RISK_OPTIONS}
              value={risk}
              onChange={(value) => {
                setRisk(value);
                setPage(1);
              }}
            />
          </div>
          <FormField
            label="Search"
            value={query}
            placeholder="permission or source"
            onChange={(event) => {
              setQuery(event.target.value);
              setPage(1);
            }}
            suffix={<Search size={14} />}
          />
        </div>
      </Panel>

      <Panel padded={false} title="Access decisions" subtitle="Newest review snapshot from the policy engine">
        {trail.loading ? (
          <div className="p-4">
            <LoadingBlock rows={5} />
          </div>
        ) : trail.error ? (
          <ErrorState message={trail.error} onRetry={() => void trail.reload()} />
        ) : decisions.length === 0 ? (
          <EmptyState
            title="No audit decisions"
            description="Adjust the subject or role filter, or refresh the review snapshot."
            icon={<ShieldCheck size={28} strokeWidth={1.5} />}
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No matching decisions"
            description="No decision matches the current filters and search term."
            action={
              <Button
                size="sm"
                onClick={() => {
                  setRisk("");
                  setQuery("");
                }}
              >
                Clear filters
              </Button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-raised text-left text-xs text-muted">
                <tr>
                  <th className="px-4 py-3">{sortHeader("subject", "Subject")}</th>
                  <th className="px-4 py-3">{sortHeader("role", "Role")}</th>
                  <th className="px-4 py-3">{sortHeader("permission", "Permission")}</th>
                  <th className="px-4 py-3">Decision</th>
                  <th className="px-4 py-3">{sortHeader("risk", "Risk")}</th>
                  <th className="px-4 py-3 w-10" aria-label="Expand" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {visible.map((decision) => {
                  const key = `${decision.subject}-${decision.permission}`;
                  const isExpanded = expanded === key;
                  return (
                    <DecisionRow
                      key={key}
                      decision={decision}
                      expanded={isExpanded}
                      onToggle={() => setExpanded(isExpanded ? null : key)}
                      onSelect={() => openDecision(decision)}
                    />
                  );
                })}
              </tbody>
            </table>
            <div className="flex items-center justify-between border-t border-line px-4 py-3 text-xs text-muted">
              <span>
                Page {currentPage} / {pageCount}
              </span>
              <div className="flex gap-2">
                <Button size="sm" disabled={currentPage <= 1} onClick={() => changePage(currentPage - 1)}>
                  Previous
                </Button>
                <Button
                  size="sm"
                  disabled={currentPage >= pageCount}
                  onClick={() => changePage(currentPage + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="Event analysis"
        subtitle="Send a JSON array of audit events to the governance analyser"
      >
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="flex flex-col gap-2">
            <label htmlFor="audit-events" className="text-xs font-medium text-muted">
              Audit events (JSON)
            </label>
            <textarea
              id="audit-events"
              value={eventsJson}
              onChange={(event) => setEventsJson(event.target.value)}
              rows={8}
              spellCheck={false}
              className="np-mono w-full rounded-control border border-line bg-bg px-3 py-2 text-xs text-text focus:border-accent focus:outline-none"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs text-muted">Expected: an array of event objects</span>
              <Button
                size="sm"
                variant="primary"
                loading={analysing}
                onClick={() => void runAnalysis()}
              >
                Run analysis
              </Button>
            </div>
            {analysisError && <p className="text-xs text-crit">{analysisError}</p>}
          </div>
          <div>
            {!summary ? (
              <EmptyState
                title="No analysis yet"
                description="Run the analyser to see risk signals grouped by actor and action."
                icon={<Activity size={26} strokeWidth={1.5} />}
              />
            ) : (
              <div className="flex flex-col gap-3">
                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded-control border border-line bg-bg px-3 py-2">
                    <p className="text-xs text-muted">Events</p>
                    <p className="np-mono text-base text-text">{formatNumber(summary.total)}</p>
                  </div>
                  <div className="rounded-control border border-crit/30 bg-crit/10 px-3 py-2">
                    <p className="text-xs text-crit">High risk</p>
                    <p className="np-mono text-base text-crit">
                      {formatNumber(summary.high_risk_events)}
                    </p>
                  </div>
                </div>
                <div>
                  <p className="mb-1.5 text-xs font-medium text-muted">Actions</p>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(summary.by_action ?? {}).map(([action, count]) => (
                      <Badge key={action} tone="info">
                        {action}: {formatNumber(count)}
                      </Badge>
                    ))}
                    {Object.keys(summary.by_action ?? {}).length === 0 && (
                      <span className="text-xs text-muted">No actions reported</span>
                    )}
                  </div>
                </div>
                <div>
                  <p className="mb-1.5 text-xs font-medium text-muted">Suspicious actors</p>
                  {summary.suspicious?.length ? (
                    <ul className="divide-y divide-line/60 rounded-control border border-line">
                      {summary.suspicious.map((actor) => (
                        <li
                          key={`${actor.actor}-${actor.action}`}
                          className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                        >
                          <span className="flex items-center gap-2 text-text">
                            <UserRound size={13} className="text-muted" />
                            {actor.actor}
                          </span>
                          <Badge tone={riskTone(actor.risk)}>{actor.action}</Badge>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-muted">No suspicious activity detected.</p>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </Panel>

      {selected && (
        <DecisionDrawer decision={selected} onClose={() => setSelected(null)} />
      )}
    </div>
  );
}

function DecisionRow({
  decision,
  expanded,
  onToggle,
  onSelect,
}: {
  decision: PolicyDecision;
  expanded: boolean;
  onToggle: () => void;
  onSelect: () => void;
}) {
  return (
    <>
      <tr className="hover:bg-raised/40">
        <td className="px-4 py-3 text-text">{decision.subject}</td>
        <td className="np-mono px-4 py-3 text-xs text-muted">{decision.role}</td>
        <td className="np-mono px-4 py-3 text-xs text-text">{decision.permission}</td>
        <td className="px-4 py-3">
          <Badge tone={decision.allowed ? "ok" : "crit"}>
            {decision.allowed ? "allowed" : "denied"}
          </Badge>
        </td>
        <td className="px-4 py-3">
          <span className="inline-flex items-center gap-2 text-xs text-text">
            <StatusDot tone={riskTone(decision.risk)} />
            {decision.risk}
          </span>
        </td>
        <td className="px-4 py-3">
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-label={expanded ? "Collapse decision" : "Expand decision"}
            className="text-muted hover:text-text"
          >
            {expanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-raised/40">
          <td colSpan={6} className="px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap gap-4">
                <span className="text-muted">
                  Source <span className="np-mono text-text">{decision.source}</span>
                </span>
                <span className="text-muted">
                  Snapshot <span className="text-text">{formatRelativeTime(new Date().toISOString())}</span>
                </span>
              </div>
              <Button size="sm" onClick={onSelect}>
                Open details
              </Button>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function DecisionDrawer({
  decision,
  onClose,
}: {
  decision: PolicyDecision;
  onClose: () => void;
}) {
  const rows: Array<[string, string]> = [
    ["Subject", decision.subject],
    ["Role", decision.role],
    ["Permission", decision.permission],
    ["Source", decision.source],
    ["Risk", decision.risk],
    ["Decision", decision.allowed ? "Allowed" : "Denied"],
    ["Reviewed", formatDateTime(new Date().toISOString())],
  ];
  return (
    <div className="fixed inset-0 z-40" role="presentation">
      <div className="absolute inset-0 bg-bg/70" onClick={onClose} aria-hidden />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Decision details"
        className="absolute inset-y-0 right-0 flex w-full max-w-md flex-col border-l border-line bg-surface shadow-panel"
      >
        <header className="flex items-center justify-between border-b border-line px-5 py-4">
          <h3 className="text-base font-semibold text-text">Decision details</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close details"
            className="rounded-control p-1 text-muted hover:bg-raised hover:text-text"
          >
            ×
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-5 py-4">
          <div className="mb-4 flex items-center gap-2">
            <Badge tone={decision.allowed ? "ok" : "crit"}>
              {decision.allowed ? "Allowed" : "Denied"}
            </Badge>
            <Badge tone={riskTone(decision.risk)}>{decision.risk} risk</Badge>
          </div>
          <dl className="divide-y divide-line/60">
            {rows.map(([label, value]) => (
              <div key={label} className="flex justify-between gap-4 py-3">
                <dt className="text-xs text-muted">{label}</dt>
                <dd className="np-mono break-all text-right text-xs text-text">{value}</dd>
              </div>
            ))}
          </dl>
        </div>
      </aside>
    </div>
  );
}
