# NetPulse Architecture

## 1. Design principles

NetPulse is a **modular monolith**. One FastAPI application owns the HTTP API,
domain services, persistence, telemetry collection, and background orchestration.
Modules have explicit boundaries, but they run in one process and share one
configuration and database. This keeps operations simple while preserving clear
seams for testing and future extraction.

The platform is designed around five constraints:

1. **One deployable web application.** A React SPA and one FastAPI backend ship
   together as a single Vercel project.
2. **Serverless-safe by default.** Long-running loops and in-memory state are
   optional development features, not assumptions baked into request handlers.
3. **Local-first persistence.** SQLite supports development and tests without
   external infrastructure. A durable database can be introduced later without
   changing domain boundaries.
4. **Explicit contracts.** API handlers use Pydantic schemas and repositories;
   domain behavior lives in services rather than SQL embedded in routes.
5. **Operational honesty.** Demo data, simulation modes, and development secrets
   are labeled and isolated from production paths.

## 2. Runtime topology

### Local development

```text
Vite dev server (optional frontend)
        |
        | /api proxy
        v
Uvicorn -> FastAPI app -> services -> repositories -> SQLite
             |
             +-> in-process EventBus
             +-> optional collector scheduler
             +-> optional local UDP syslog/NetFlow listeners
```

### Vercel target

```text
Single Vercel project (Services mode)
  /                -> frontend static service (Vite)
  /api/*           -> backend service (FastAPI)
  cron schedules   -> maintenance endpoints on the backend service
  SQLite           -> /tmp demo database, ephemeral
```

The repository currently has automatic deployments disabled. The Services
configuration is prepared in phases and is not deployed during normal
development.

## 3. Backend module map

| Module | Responsibility |
| --- | --- |
| `app.main` | Application factory, lifespan, health endpoints, middleware |
| `app.api.deps` | Authentication context, RBAC dependencies, DB sessions, demo readiness |
| `app.api.middleware` | Request IDs, access logs, security headers, exception envelopes |
| `app.api.v1.*` | Versioned HTTP routers for each domain |
| `app.services.*` | Auth, RBAC, audit, inventory, import/export, vault, and future domain services |
| `app.collectors.*` | SNMP, ICMP, host, synthetic, syslog, NetFlow, BGP, MIB, circuit breaker |
| `app.db.*` | Engine/session management, repositories, schema creation, demo seeding |
| `app.models.*` | SQLAlchemy ORM entities and enums |
| `app.schemas.*` | Pydantic request/response models |
| `app.core.*` | Settings, logging, security, permissions, events, cache, pagination, network utilities |

### Request lifecycle

1. Uvicorn or Vercel invokes the ASGI app.
2. Middleware assigns a request ID, records timing, and adds security headers.
3. A dependency resolves the database session and authenticated principal.
4. The route validates input with Pydantic and performs authorization.
5. Domain logic executes through services and repositories.
6. The response is serialized with a stable schema and audited where required.
7. Errors become a unified JSON envelope with a correlation ID.

### Authentication and authorization

- JWT access tokens and refresh tokens are signed with the configured secret.
- API keys are hashed at rest and resolved to an organization and role.
- RBAC permissions are declared in `app/core/security.py` and enforced through
  dependencies.
- Sessions, lockouts, and token revocation are tracked for local deployments.
  Serverless instances should treat them as best-effort because memory is not
  shared between instances.
- The vault encrypts credential secrets with Fernet and redacts them on reads.

## 4. Data model

The ORM is grouped into identity, inventory, telemetry, topology, alerting, and
automation families. Tables are created with SQLAlchemy metadata for SQLite.
The demo seeder builds a coherent multi-site enterprise dataset used by tests
and the local UI.

Key relationships:

- An organization owns users, sites, devices, credentials, tags, and policies.
- A site contains racks; racks contain devices; devices expose interfaces.
- Subnets and VLANs organize address space; allocations bind IPs to interfaces.
- Telemetry samples reference devices and collectors.
- Alerts reference rules; incidents aggregate alerts and timeline entries.
- Topology links and dependency edges connect devices and services.
- Automation snapshots, diffs, evaluations, playbooks, and reports reference
  devices and organizations.

Repositories isolate query construction. Services coordinate multiple
repositories and enforce invariants. API handlers should not contain business
logic beyond validation and orchestration.

## 5. Collectors and telemetry

Collectors implement a shared lifecycle: target normalization, concurrency
control, timeouts, retries, circuit breaking, result construction, metrics, and
event publication.

- **SNMP** polls standard MIB-II and vendor OIDs; it computes counter deltas and
  interface utilization.
- **ICMP** probes latency, loss, jitter, and MOS; it supports system ping and
  TCP fallback.
- **Host** collects local OS metrics through `psutil` and simulates remote hosts.
- **Synthetic** performs HTTP, TCP, DNS, and TLS checks.
- **Syslog** parses RFC 3164 and RFC 5424 messages and tags events.
- **NetFlow** decodes v5/v9/IPFIX records and runs top-talker and anomaly
  analysis.
- **BGP** summarizes peer sessions and route health.

Simulation mode is deterministic by target and time bucket. It lets the API and
UI exercise realistic data without network access. In serverless environments,
collectors run on demand or from scheduled endpoints; UDP listeners are only
available in local worker mode.

## 6. Events and real time

`app/core/events.py` provides an in-process EventBus with bounded history,
topics, subscriptions, and diagnostics. Collectors and services publish domain
events. WebSocket clients subscribe to topics such as telemetry, alerts,
incidents, syslog, topology, and agents.

Because process-local state does not scale across serverless instances, the API
also exposes a polling snapshot endpoint that returns recent events and NOC
KPIs in one response. The frontend can use WebSockets locally and polling or
server-sent events when deployed.

## 7. Persistence and migrations

SQLite is the default database. It supports file-backed development and
in-memory tests. The schema is currently created from ORM metadata on startup.
Alembic is a declared dependency and migrations will be added as the schema
stabilizes.

Serverless storage is ephemeral. The Vercel configuration uses `/tmp` for a
demo database and seeds it on cold start. This is intentionally a demo mode,
not a durable production data store.

## 8. Deployment architecture

The target is one Vercel project in Services mode:

- `frontend/` builds with Vite and serves the SPA.
- `backend/` builds as a FastAPI service with entrypoint `app.main:app`.
- Top-level rewrites send `/api/*` to the backend and everything else to the
  frontend.
- Scheduled maintenance endpoints are invoked by Vercel Cron/Schedules with a
  shared secret.
- `vercel.json` sets `git.deploymentEnabled` to `false`.

Alternative considered: a single FastAPI process serving the built SPA. It was
rejected because Vercel Functions are optimized for request/response workloads
and static assets belong on the CDN. The Services shape keeps one project and
one domain while respecting that split.

## 9. Frontend plan

The frontend is a TypeScript React application built with Vite. It uses a
generated or typed API client, route-level authentication, query caching, and
feature modules for dashboard, inventory, IPAM, telemetry, alerting, topology,
automation, and administration. Tests use Vitest and Testing Library; critical
flows use Playwright.

## 10. Testing strategy

- Unit tests cover pure functions, schemas, repositories, collectors, and
  security primitives.
- Integration tests exercise routers with an in-memory database and a FastAPI
  test client.
- Frontend tests cover components, hooks, and API interactions.
- End-to-end tests cover authentication, inventory, telemetry, alerting, and
  administrative flows.
- CI runs lint, Python tests, and a LOC report on every pull request.

## 11. Architecture decisions

| Decision | Rationale |
| --- | --- |
| Modular monolith | Simple operations, shared transactions, clear module seams |
| FastAPI + Pydantic | Typed request handling, OpenAPI generation, async support |
| SQLAlchemy repositories | Testable persistence boundaries without leaking SQL into routes |
| SQLite default | Zero-infrastructure local development and deterministic tests |
| Vercel Services target | One project, one domain, static frontend plus one backend |
| Automatic deployments off | Code-first development and explicit production control |
| Optional local worker mode | Keeps serverless handlers fast while preserving live collection locally |
| Deterministic simulation | Realistic demos and tests without network dependencies |
