# NetPulse

**Enterprise Network & Infrastructure Observability Platform**

[![CI](https://github.com/jerryboss322/network-mon/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/jerryboss322/network-mon/actions/workflows/ci.yml)

NetPulse is a modular, full-stack network observability platform. It combines a
FastAPI backend with a React frontend and is designed to ship as a single
Vercel project. The backend covers asset inventory, physical infrastructure,
IP address management, credentials, telemetry ingestion, alerting, automation,
topology, and operations workflows.

The project is developed code-first. Automatic deployments are intentionally
disabled in `vercel.json`; every change is reviewed through a pull request
against `develop`.

## What it does

| Domain | Capabilities |
| --- | --- |
| CMDB | Organizations, sites, racks, devices, interfaces, device groups, dynamic groups |
| DCIM | Site health, rack occupancy, U-slot elevation, power and capacity views |
| IPAM | IPv4/IPv6 subnets, CIDR/VLSM calculation, VLANs, allocations, overlap checks |
| Credentials | Fernet-encrypted credential profiles with rotation and redacted reads |
| Telemetry | SNMP, ICMP, host OS, synthetic probes, syslog, NetFlow/IPFIX, BGP |
| Diagnostics | Ping, traceroute, MTR, TLS inspection, DNS resolution, MIB browsing |
| Edge agents | Registration, heartbeat, lifecycle, batch ingestion |
| Real time | WebSocket event streams plus a serverless polling snapshot fallback |
| Alerting | Rules, evaluations, incidents, suppression, escalation, notifications, SLOs |
| Automation | Config snapshots, diffs, compliance, playbooks, scheduled reports, plugins |
| Topology | Nodes, links, dependency edges, discovery jobs, graph analysis |
| Access control | JWT access/refresh tokens, API keys, RBAC, sessions, audit logs |
| Operations | Health/readiness probes, request tracing, structured logs, rate limits |

Some domains are fully implemented, others have models and seed data but no
service or API layer yet. The [roadmap](#roadmap) tracks the remaining work.

## Architecture at a glance

```text
Browser (React + TypeScript SPA)
        |
        | HTTPS /api/v1
        v
FastAPI modular monolith (backend/app)
  |-- api/v1          HTTP routers and dependencies
  |-- services        Domain services and orchestration
  |-- collectors      Protocol collectors and simulation profiles
  |-- db              SQLAlchemy engine, repositories, seeding
  |-- models          ORM entities
  |-- schemas         Pydantic request/response contracts
  |-- core            Config, logging, security, events, caching, pagination
  |
  +-- SQLite (local file; /tmp demo database on Vercel)
  +-- In-process EventBus -> WebSocket / snapshot clients
```

The backend is a **modular monolith**, not a set of microservices. Modules share
one process, one configuration surface, and one database. The target deployment
is a single Vercel project in Services mode: a static Vite frontend service and
one FastAPI backend service behind one domain. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Repository layout

```text
backend/app/              FastAPI application and domain modules
backend/app/api/v1/       Versioned HTTP routers
backend/app/collectors/   SNMP, ICMP, host, synthetic, syslog, NetFlow, BGP
backend/app/services/     Domain services
backend/app/db/           SQLAlchemy engine, repositories, demo seeder
backend/app/models/       ORM models
backend/app/schemas/      Pydantic schemas
backend/app/core/         Config, security, events, logging, utilities
tests/                    Pytest unit and integration tests
scripts/                  Developer and delivery reporting tools
docs/                     Architecture, process, and runbook documentation
api/index.py              Compatibility ASGI entrypoint for Vercel
vercel.json               Vercel configuration with deployments disabled
pyproject.toml            Package metadata, dependencies, pytest, Ruff
```

## Quick start

Requirements: Python 3.12 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
cp .env.example .env
uvicorn app.main:app --reload --app-dir backend
```

Open:

- API documentation: <http://127.0.0.1:8000/docs>
- OpenAPI schema: <http://127.0.0.1:8000/openapi.json>
- Health probe: <http://127.0.0.1:8000/api/health>

The application creates its SQLite schema and seeds an enterprise demo dataset
on first startup. The demo data is for local development only.

### Configuration

Configuration is environment-driven. Copy `.env.example` to `.env` and replace
the secret placeholders. The most important settings are:

| Variable | Purpose |
| --- | --- |
| `NETMON_ENV` | `development`, `test`, `staging`, or `production` |
| `NETMON_SECRET_KEY` | JWT signing secret |
| `NETMON_VAULT_KEY` | Fernet key for credential encryption |
| `NETMON_DATABASE_URL` | SQLAlchemy database URL; SQLite by default |
| `NETMON_CORS_ORIGINS` | Comma-separated browser origins |
| `NETMON_COLLECTORS_ENABLED` | Enable live collectors outside serverless |
| `NETMON_SIMULATE_DEMO` | Enable deterministic demo telemetry |
| `NETMON_CRON_SECRET` | Shared secret for scheduled maintenance endpoints |

Never commit `.env` or real credentials. The defaults in the repository are
development-only and must not be used in production.

## API surface

The v1 API is mounted under `/api/v1` and includes:

- `/auth`, `/users`, `/organizations`, `/api-keys`, `/audit`
- `/sites`, `/racks`, `/devices`, `/device-groups`, `/interfaces`
- `/subnets`, `/vlans`, `/ip-addresses`, `/vault`, `/network-tools`
- `/telemetry`, `/agents`, `/ws`
- `/health`, `/system`

The generated OpenAPI document is the source of truth for request and response
shapes. Routers are composed in `backend/app/api/v1/router.py`.

## Testing and quality

```bash
pytest
ruff check .
```

The test suite uses in-memory SQLite databases and FastAPI test clients. Tests
are organized by phase:

- `tests/unit/` for pure functions, models, repositories, and collectors
- `tests/integration/` for end-to-end API behavior

CI runs lint, tests, and a `cloc` report on every pull request. The lint gate
starts with fatal correctness rules and will expand as legacy code is cleaned
up.

## Deployment policy

**Automatic deployments are disabled.** `vercel.json` sets
`git.deploymentEnabled` to `false` for all branches, and no deployment command
is run during development.

The intended production shape is one Vercel project in Services mode:

- `frontend/` built with Vite and served as a static service
- `backend/` deployed as one FastAPI service
- `/api/*` routed to the backend and all other paths routed to the frontend

SQLite is used for local development and as an ephemeral `/tmp` demo database
when running on Vercel. It is not a durable production database. Deployment is
a separate, explicitly approved operation.

## Roadmap

1. Consolidate the service layer and remove duplicate API logic.
2. Complete alerting: evaluation, deduplication, incidents, notifications,
   escalation, on-call, and SLOs.
3. Complete automation and network configuration management.
4. Complete topology, discovery, time-series rollups, and retention.
5. Add the React frontend and its test suite.
6. Add the local edge agent, CLI, and Python SDK as repository tooling.
7. Harden packaging, observability, security, and documentation.

Progress against delivery targets is tracked in
[docs/PROGRESS.md](docs/PROGRESS.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Create a feature branch from `develop`,
open a pull request, and keep each change focused and tested.

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and secret-handling
rules.

## License

MIT. See `pyproject.toml` for package metadata.
