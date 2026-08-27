# Development Guide

## Prerequisites
- Python 3.11+
- Node.js 20+
- PostgreSQL 16+
- Redis 7+

## Setup

```bash
# Start DB + Redis
docker compose -f docker-compose.dev.yml up -d

# Backend
cd api
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001

# Frontend
cd ui
npm install
VITE_API_BASE_URL=http://localhost:8001 npm run dev

# Worker
cd worker
python -m app.main
```

## Testing

```bash
cd api
pytest
pytest --cov=app
```

## ATT&CK data sync (optional)

```bash
python scripts/sync_attack_stix.py
```

Generates `shared/data/attack_enterprise_techniques.json` from official MITRE ATT&CK Enterprise STIX.

## Linting

```bash
# Backend
pip install ruff black
ruff check api/
black api/

# Frontend
cd ui && npm run lint
```
