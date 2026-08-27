# CYWEX Deploy Runbook

## Objetivo

Esta guia documenta el despliegue, operacion y puesta en marcha de CYWEX con las capacidades actualmente implementadas para:

- gestion multi-tenant de hallazgos, activos y escaneos
- cola de escaneos con worker
- integracion Tenable VM por proyecto
- sincronizacion de tenant Tenable hacia `assets` y `findings`
- auto-sync periodico de Tenable
- ejecucion de scan remoto en Tenable desde la pagina `Scans`
- dashboards y vistas operativas ajustadas para datos Tenable

Esta documentacion esta pensada para subirse al repositorio y servir como referencia de despliegue para terceros.

## Estado funcional actual

### Integracion Tenable VM

- Credenciales almacenadas cifradas por proyecto.
- Prueba de conexion contra `/scanners`.
- Sincronizacion manual desde `Integrations > Tenable VM`.
- Sincronizacion automatica por intervalo desde el `worker`.
- Importacion de todos los activos del tenant visibles por la cuenta configurada.
- Importacion de vulnerabilidades activas a `findings`.
- Cierre de hallazgos Tenable cuando dejan de aparecer en el tenant.
- Dedupe por host/IP para evitar activos duplicados dentro del mismo proyecto.

### Scans con Tenable

- Desde `Scans` se puede lanzar `Tenable VM` como un scan real del sistema.
- El flujo crea un `Advanced Network Scan` remoto en Tenable con el objetivo del activo seleccionado.
- Se prioriza un scanner `Internal Scanner` si existe y, si no existe, un scanner `managed` dedicado. Como ultimo fallback se usa cloud scanner.
- El scan remoto ya no se elimina automaticamente en Tenable al finalizar. Se conserva para revision o borrado manual desde Tenable.
- El scan local conserva metadatos del scan remoto como `remote_scan_id` y `remote_scanner_name`.

### UI operacional

- `Assets` segmentado en `Todos`, `Hosts`, `Web / APIs` y `Manuales`.
- `Findings` segmentado con la misma logica.
- `Dashboard` consume carga completa paginada y tiene filtro para excluir hallazgos informativos.

## Arquitectura

### Servicios

| Servicio | Puerto | Funcion |
| --- | --- | --- |
| `ui` | `5174` en Docker dev | Interfaz React + Vite |
| `api` | `8001` host -> `8000` container | API FastAPI |
| `worker` | sin puerto publico | Cola de scans y auto-sync Tenable |
| `db` | `5432` | PostgreSQL |
| `redis` | `6379` interno | Cola y rate limit |

### Flujo basico

1. La UI habla con `api`.
2. `api` persiste activos, hallazgos, escaneos e integraciones en PostgreSQL.
3. `api` publica scans en Redis.
4. `worker` consume la cola y ejecuta herramientas locales o scans remotos Tenable.
5. El resultado vuelve al `api` y se refleja en `findings`, `assets`, `dashboard` y `scans`.

## Requisitos

### Opcion recomendada: Docker

- Docker Engine
- Docker Compose v2

Validacion:

```bash
docker --version
docker compose version
```

### Opcion local sin Docker

- Python 3.11+
- Node.js 20+
- PostgreSQL 16+
- Redis 7+

## Dependencias por componente

### API (`api/requirements.txt`)

- `fastapi==0.129.0`
- `starlette==0.49.1`
- `uvicorn[standard]==0.30.6`
- `sqlalchemy==2.0.36`
- `psycopg[binary]==3.2.3`
- `pydantic==2.9.2`
- `pydantic-settings==2.6.1`
- `python-multipart==0.0.22`
- `alembic==1.13.3`
- `passlib[bcrypt]==1.7.4`
- `PyJWT[crypto]==2.9.0`
- `redis==5.0.8`
- `reportlab==4.2.5`

### Worker (`worker/requirements.txt`)

- `requests==2.32.4`
- `jsonschema==4.23.0`
- `redis==5.0.8`

### Frontend (`ui/package.json`)

- `react 18.3.1`
- `react-dom 18.3.1`
- `react-router-dom ^7.13.1`
- `recharts ^3.7.0`
- `vite ^7.3.1`
- `@vitejs/plugin-react ^5.1.4`
- `esbuild ^0.27.3`

### Herramientas que el worker instala en Docker

El `worker` ya instala estas herramientas dentro de su imagen. Si despliegas con Docker, no hace falta instalarlas a mano en el host.

- `osv-scanner` `v1.7.2`
- `vulnapi` `v0.8.10`
- `nuclei` `v3.2.1`
- `wapiti3`

## Variables de entorno clave

CYWEX usa `.env` como fuente principal de configuracion en Docker.

### Requeridas

- `JWT_SECRET`
- `DATABASE_URL`
- `POSTGRES_DB`
- `POSTGRES_USER`
- `POSTGRES_PASSWORD`
- `REDIS_URL`
- `API_KEY`
- `API_BASE_URL`

### Seguridad y autenticacion

- `COOKIE_SECURE`
- `COOKIE_SAMESITE`
- `COOKIE_DOMAIN`
- `REGISTRATION_ENABLED`
- `LOGIN_MAX_ATTEMPTS`
- `PASSWORD_EXPIRY_DAYS`
- `RATE_LIMIT_PER_MIN`
- `AUDIT_LOGS_ENABLED`
- `JWT_EXPIRES_MIN`
- `JWT_REFRESH_DAYS`

### Tenable y worker

- `TENABLE_SYNC_POLL_SECONDS`
  Descripcion: frecuencia con la que el worker revisa proyectos Tenable con auto-sync vencido.
  Recomendado: `60`

### Build args opcionales del worker en produccion

- `OSV_VERSION`
- `VULNAPI_VERSION`
- `NUCLEI_VERSION`

## Despliegue rapido con Docker

### 1. Clonar el repositorio

```bash
git clone <URL_DEL_REPOSITORIO>
cd vulninventory-main
```

### 2. Crear `.env`

```bash
cp .env.example .env
```

### 3. Editar `.env`

Configura como minimo:

- `JWT_SECRET` con una cadena segura de 32+ caracteres.
- `API_KEY` para la comunicacion `worker -> api`.
- `DEV_MODE=false` si no es un entorno de desarrollo.
- `COOKIE_SECURE=true` si vas a exponer por HTTPS.
- `CORS_ORIGINS` con tus dominios reales.

Generadores utiles:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 4. Construir e iniciar servicios

```bash
docker compose up -d --build
```

### 5. Ejecutar migraciones

Siempre corre migraciones despues de levantar o actualizar la imagen del API:

```bash
docker compose exec -T api alembic upgrade head
```

### 6. Verificar servicios

```bash
docker compose ps
```

### 7. Abrir la plataforma

- UI Docker dev: `http://localhost:5174`
- API: `http://localhost:8001`

## Despliegue en produccion

El repositorio incluye `docker-compose.prod.yml` con:

- `db`
- `api`
- `worker`
- `ui`
- `caddy`
- `backup`
- `redis`

### Variables minimas adicionales para produccion

- `CADDY_DOMAIN`
- `CADDY_EMAIL`
- `API_KEYS` si necesitas mas de una API key de servicio

### Ejecucion sugerida

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml exec -T api alembic upgrade head
```

### Checklist de endurecimiento

- `DEV_MODE=false`
- `COOKIE_SECURE=true`
- `REGISTRATION_ENABLED=false` despues de crear usuarios administradores
- `CORS_ORIGINS` restringido al dominio real
- backup periodico de PostgreSQL
- credenciales de base de datos distintas a las de ejemplo
- TLS valido delante de la app

## Desarrollo local sin Docker completo

### Infra minima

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

#### Opcion recomendada

Usar el worker en Docker, porque ya trae `osv-scanner`, `vulnapi`, `nuclei` y `wapiti3` preinstalados.

#### Opcion manual

```bash
cd worker
pip install -r requirements.txt
API_BASE_URL=http://localhost:8001 python -m app.main --mode queue
```

## Primer arranque funcional

### Crear usuario

1. Abre la UI.
2. Registra un usuario.
3. Completa el perfil.
4. Crea o selecciona un cliente y proyecto.

### Datos demo opcionales

```bash
docker compose exec -T api python -m app.seed_demo
```

## Operacion de Tenable VM

### Configurar integracion

1. Ir a `Integrations`.
2. Abrir `Tenable VM`.
3. Definir:
   - `Base URL`
   - `Access Key`
   - `Secret Key`
4. Guardar.
5. Ejecutar `Guardar y probar conexion`.

### Sincronizacion de tenant

Una vez configurado, puedes:

- ejecutar `Guardar y sincronizar inventario`
- activar auto-sync por intervalo

Resultado esperado:

- Tenable importa activos a `Assets`
- Tenable importa vulnerabilidades activas a `Findings`
- el `Dashboard` refleja esa data

### Scan remoto desde `Scans`

1. Abrir `Scans`.
2. Elegir `Scan Tenable`.
3. Seleccionar activo.
4. Elegir `Tenable VM`.
5. Confirmar.

Resultado esperado:

- CYWEX crea un `Advanced Network Scan` remoto en Tenable.
- CYWEX usa el objetivo del activo seleccionado.
- CYWEX intenta usar un `Internal Scanner` o un scanner `managed` antes que cloud.
- El scan remoto queda conservado en Tenable.
- Los hallazgos del activo se sincronizan y se asocian al `scan_id` local.

## Comandos de actualizacion despues de un `git pull`

```bash
git pull
docker compose up -d --build api worker ui
docker compose exec -T api alembic upgrade head
docker compose ps
```

Si cambias solo frontend:

```bash
docker compose up -d --build ui
```

Si cambias API o worker:

```bash
docker compose up -d --build api worker
docker compose exec -T api alembic upgrade head
```

## Troubleshooting

### La UI sigue mostrando codigo viejo

Accion:

```bash
docker compose build --no-cache ui
docker compose up -d ui
```

Luego hacer recarga fuerte en el navegador.

### `Findings` o `Assets` rompen por un bundle viejo

Sintoma comun:

- `ReferenceError` en consola para un import ya corregido.

Accion:

- rebuild sin cache de `ui`
- recarga fuerte del navegador

### Login devuelve `429`

Posible causa:

- rate limiting activado mientras el navegador hacia muchas consultas.

Accion:

- esperar 1 minuto
- verificar `RATE_LIMIT_PER_MIN`
- reiniciar `redis` si necesitas limpiar buckets temporales

### El worker no puede hablar con `api` al arrancar

Sintoma comun en logs:

- `Connection refused` hacia `http://api:8000`

Esto puede pasar durante el arranque inicial del compose. Suele corregirse solo una vez el API termina de iniciar.

Si persiste:

```bash
docker compose restart api worker
```

### Tenable usa cloud scanner en vez de interno

CYWEX intenta priorizar un scanner interno/managed visible para la cuenta configurada.

Si aun usa cloud scanner:

- verifica que el scanner interno aparezca en `GET /scanners`
- verifica que el scanner este `on`
- verifica que la API key tenga visibilidad sobre ese scanner

### El scan remoto desaparece en Tenable

Comportamiento esperado actual:

- CYWEX ya no lo borra automaticamente.

Si desaparece, la causa ya es de Tenable o de limpieza manual externa.

### Migraciones no aplicadas

Siempre corre:

```bash
docker compose exec -T api alembic upgrade head
```

Especialmente despues de cambios que afecten:

- integraciones Tenable
- auto-sync
- restricciones de activos

## Archivos utiles para publicar en GitHub

- `README.md`
- `docs/deploy-runbook.md`
- `docs/deployment.md`
- `docs/development.md`
- `.env.example`
- `docker-compose.yml`
- `docker-compose.prod.yml`

## Recomendacion de publicacion

Cuando subas esto a GitHub, deja el `README.md` corto y orientado a onboarding, y usa esta guia como documento operativo principal.

Ruta recomendada de lectura:

1. `README.md`
2. `docs/deploy-runbook.md`
3. `docs/development.md`
