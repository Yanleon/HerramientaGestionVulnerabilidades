# Deployment Guide

La guia operativa completa esta en:

- [`docs/deploy-runbook.md`](deploy-runbook.md)

## Docker (Recommended)

```bash
git clone <URL_DEL_REPOSITORIO>
cd vulninventory-main
cp .env.example .env
docker compose up -d --build
docker compose exec -T api alembic upgrade head
```

Services (default):

- UI: `http://localhost:5174`
- API: `http://localhost:8001`

## Production Checklist

- [ ] Set strong `JWT_SECRET` (min 32 chars)
- [ ] Set `COOKIE_SECURE=true`
- [ ] Set `DEV_MODE=false`
- [ ] Set `REGISTRATION_ENABLED=false` (after creating admin)
- [ ] Set `CORS_ORIGINS` to your domain only
- [ ] Set `COOKIE_DOMAIN` to your domain
- [ ] Use HTTPS (reverse proxy: Caddy, Nginx, or Traefik)
- [ ] Run `alembic upgrade head` after every image update
- [ ] Backup PostgreSQL regularly
- [ ] Change default DB password
