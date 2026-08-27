![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python 3.11+](https://img.shields.io/badge/Python-3.11+-green.svg)
![React 18](https://img.shields.io/badge/React-18-61dafb.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.129-009688.svg)
![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ED.svg)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791.svg)
![Redis 7](https://img.shields.io/badge/Redis-7-DC382D.svg)
![Tenable VM](https://img.shields.io/badge/Tenable-VM-00A6B5.svg)

# CYWEX Vulnerability Management

**Language:** [Espanol](README.md) | English

CYWEX is an open source vulnerability management platform for pentest teams, blue teams, and cybersecurity consulting operations. It centralizes findings, assets, scans, and integrations across clients and projects.

## Overview

- Multi-tenant by organizations and projects
- Finding lifecycle management with severity, status, CWE, OWASP, and comments
- Asset inventory with operational views for hosts, web/API, and manual assets
- Queue-based scan execution with a dedicated worker
- Per-project Tenable VM integration
- Tenant synchronization from Tenable into `Assets` and `Findings`
- Periodic Tenable auto-sync from the worker
- Remote Tenable scan execution from the `Scans` page
- Dashboard with full paginated loading and `info` severity filtering

## Components

| Component | Stack / Libraries | Description |
| --- | --- | --- |
| UI | React 18, React Router, Recharts, Vite | Web interface, dashboards, findings, assets, scans |
| API | FastAPI, SQLAlchemy, Pydantic, Alembic, Redis client | Endpoints, auth, integrations, persistence |
| Worker | Python, Requests, Redis, JSONSchema | Scan queue, Tenable auto-sync, processing |
| Database | PostgreSQL 16 | Findings, assets, users, projects, scans |
| Queue / rate limit | Redis 7 | Scan queue and rate limiting |
| External scanners | Nuclei, Wapiti, OSV Scanner, VulnAPI, Tenable VM | Local and remote execution depending on tool |

## Current capabilities

### Findings

- Full lifecycle: `open`, `triaged`, `accepted`, `fixed`, `false_positive`
- Comments and assignment
- Grouping by asset and occurrence count
- Operational segmentation in the UI

### Assets

- Hosts, APIs, web apps, repos, containers, and network ranges
- Context via environment, criticality, and tags
- Segmented views: `Hosts`, `Web / APIs`, `Manual`
- Clear Tenable vs manual source identification

### Tenable VM

- Encrypted credentials per project
- Connection test against `/scanners`
- Manual tenant sync
- Configurable auto-sync interval
- Remote `Advanced Network Scan` execution from `Scans`
- Preference for internal/managed scanner when visible
- Remote scan is no longer deleted automatically in Tenable

### Dashboard

- KPIs for findings, assets, and scans
- Trends, tools, top assets, and heatmap
- Full paginated data loading
- Filter to exclude informational findings (`info`)

## Quick start

### Requirements

- Docker
- Docker Compose v2

Validation:

```bash
docker --version
docker compose version
```

### 1. Clone

```bash
git clone <REPOSITORY_URL>
cd vulninventory-main
```

### 2. Configure environment

```bash
cp .env.example .env
```

Configure at least:

- `JWT_SECRET`
- `API_KEY`
- `DATABASE_URL`
- `POSTGRES_DB`
- `POSTGRES_USER`
- `POSTGRES_PASSWORD`

Useful generators:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 3. Build and start

```bash
docker compose up -d --build
```

### 4. Run migrations

```bash
docker compose exec -T api alembic upgrade head
```

### 5. Open the platform

- UI: `http://localhost:5174`
- API: `http://localhost:8001`

### 6. Verify services

```bash
docker compose ps
```

## Recommended Tenable VM workflow

1. Go to `Integrations > Tenable VM`
2. Save `Base URL`, `Access Key`, and `Secret Key`
3. Run the connection test
4. Run a manual sync to populate the initial inventory
5. Enable auto-sync if needed
6. Go to `Scans > Scan Tenable`
7. Select an asset
8. Choose `Tenable VM`
9. Execute the remote scan in Tenable

## Documentation

- [Deploy Runbook](docs/deploy-runbook.md)
- [Deployment Guide](docs/deployment.md)
- [Development Guide](docs/development.md)
- [Architecture](docs/architecture.md)
- [API Reference](docs/api-reference.md)
- [VulnDB Import](docs/vulndb-import.md)

## Quick troubleshooting

### 1. UI is still serving stale frontend code

```bash
docker compose build --no-cache ui
docker compose up -d ui
```

Then force-refresh the browser.

### 2. Migrations were not applied

```bash
docker compose exec -T api alembic upgrade head
```

### 3. Login returns `429`

- wait 1 minute
- review `RATE_LIMIT_PER_MIN`
- restart Redis if temporary rate limit buckets must be cleared

### 4. Worker cannot reach API on startup

```bash
docker compose restart api worker
```

### 5. Tenable uses a cloud scanner

CYWEX tries to prefer an internal/managed scanner if the configured API key can see it. If none is visible, it falls back to a cloud scanner.

### 6. Remote scan is missing in Tenable

Current expected behavior: CYWEX does not auto-delete the remote scan anymore. If it is missing, review Tenable-side permissions or tenant policies.

## Local development

### Minimal infra

```bash
docker compose -f docker-compose.dev.yml up -d
```

### API

```bash
cd api
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8001
```

### UI

```bash
cd ui
npm install
VITE_API_BASE_URL=http://localhost:8001 npm run dev
```

### Worker

Using the worker in Docker is recommended because the image already includes Nuclei, Wapiti, OSV Scanner, and VulnAPI.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT - see [LICENSE](LICENSE).
