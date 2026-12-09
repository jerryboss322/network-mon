# Delivery Progress

This document tracks the code-first delivery of NetPulse against the agreed
targets. It is updated at phase boundaries and can be regenerated with the
commands below.

## Targets

| Metric | Target | Measurement |
| --- | --- | --- |
| Authored code lines | 200,000 | `cloc` with the canonical exclusions |
| Commits on `develop` | More than 100 | `git rev-list --count develop` |
| Merged pull requests | 100 or more | GitHub PRs targeting `develop` |
| Deployment | None during development | `vercel.json` guard, no deploy commands |

Canonical LOC command:

```bash
cloc . --exclude-dir=node_modules,dist,build,.next,.git,coverage,vendor
```

Reporting tools:

```bash
python3 scripts/loc_report.py --target 200000
python3 scripts/delivery_report.py --branch develop
```

Both scripts support `--json` for automation. `loc_report.py` requires `cloc`;
`delivery_report.py` requires `git` and uses `gh` when available for the merged
PR count.

## Snapshot

Last updated after adding notification channel integration tests (list, get nonexistent → 404). All backend routers + WebSocket stream covered; frontend: 73 tests across 23 files; backend full suite green: 825 passed.

| Metric | Baseline | Current | Target | Progress |
| --- | ---: | ---: | ---: | ---: |
| Code lines | 63,720 | 107,868 | 200,000 | 53.93% |
| Commits on `develop` | 71 | 77 | >100 | 77.00% |
| Merged PRs | 0 | 6 | 100 | 6.00% |
| CI workflows | 0 | 1 | 1+ | complete |
| Automatic deploys | on | disabled | disabled | complete |

The baseline was captured before the delivery reset. The current values change
with every merge; use the reporting tools for the authoritative numbers.

## Pull request log

| PR | Area | Outcome |
| ---: | --- | --- |
| 1 | Deployment safety | Disabled automatic Vercel deployments; added `vercel.json` guard |
| 2 | CI and governance | Added lint/test/LOC CI, PR template, contributing and security docs |
| 3 | Collectors | Added SNMP, ICMP, host, synthetic, syslog, NetFlow, BGP, MIB framework |
| 4 | Telemetry API | Added telemetry, agent, ingestion, WebSocket, and snapshot endpoints |
| 5 | Collector tests | Aligned Phase 3 unit tests with collector contracts |
| 6 | Legacy retirement | Removed Streamlit prototype; rewrote README; added architecture doc |
| 7 | Delivery reporting | Added cloc-aligned LOC reporting and delivery progress tooling |

## Roadmap

### Phase 0 - Foundation (complete)

- [x] Delete the Streamlit webhook and verify no deployment hooks remain.
- [x] Create `develop` and adopt feature-branch pull requests.
- [x] Disable automatic Vercel deployments.
- [x] Add CI, contribution guidance, security policy, and environment template.
- [x] Land the collector framework, telemetry API, agent API, and realtime API.
- [x] Retire the legacy prototype and document the target architecture.
- [x] Add delivery reporting and this progress document.

### Phase 1 - Backend consolidation

- [ ] Normalize package layout and service boundaries.
- [ ] Remove duplicate API logic and route-level SQL.
- [ ] Align Pydantic schemas with ORM models.
- [ ] Add Alembic baseline migration and migration checks.
- [ ] Expand Ruff rules in ratchets.
- [ ] Raise backend unit and integration coverage.

### Phase 2 - Alerting and incident response

- [ ] Alert rules, evaluation engine, and rule testing.
- [ ] Alert lifecycle, deduplication, suppression, and maintenance windows.
- [ ] Incidents, timelines, ownership, and correlation.
- [ ] Notification channels, templates, routing, retries, and dead letters.
- [ ] Escalation policies and on-call schedules.
- [ ] SLOs, error budgets, and burn-rate alerts.
- [ ] Scheduled evaluation endpoint and local worker mode.
- [ ] Operator documentation and alerting runbooks.

### Phase 3 - Automation and network change

- [x] Configuration snapshots, normalization, and diffs.
- [x] Compliance policies, checks, and evidence.
- [x] Playbooks, approvals, and guarded execution.
- [x] Scheduled reports and exports.
- [x] Plugin registry and extension contracts.

### Phase 4 - Topology and discovery

- [x] Topology nodes, links, dependencies, and blast-radius analysis.
- [x] Discovery jobs for subnets, neighbors, and inventory reconciliation.
- [x] Graph APIs, layout hints, and path analysis.

### Phase 5 - Time series and operations

- [x] Metric rollups, retention policies, and downsampling.
- [x] Capacity forecasting and anomaly summaries.
- [x] Status pages and maintenance communications.
- [ ] Search, saved views, and operations dashboards.

### Phase 6 - Frontend

- [x] Vite + React + TypeScript application and design system.
- [x] Authentication shell, API client, query cache, and error handling.
- [x] Dashboard, inventory, IPAM, telemetry, alerting, topology, automation,
      reports, administration, and settings pages.
- [x] Component tests (vitest) for core pages and UI primitives (39 tests).
- [ ] End-to-end flows (Playwright).
- [ ] Vercel Services wiring with frontend and backend in one project.

### Phase 7 - Local tooling and hardening

- [x] Edge agent, CLI, and Python SDK under `tools/`.
- [ ] Packaging, SBOM, dependency review, and security checks.
- [ ] Observability, tracing, structured logs, and runbooks.
- [ ] Documentation set and release notes.

## Working agreements

- Every change lands through a pull request against `develop`.
- Each PR must pass lint and tests before merge.
- Automatic deployments stay disabled until an explicit production release.
- SQLite remains the demo database; no Postgres or Docker requirement.
- Features must be functional and tested; no generated filler.
- Tests and documentation count toward the code-line target.
