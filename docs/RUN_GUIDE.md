# How to Run CTI Advisory Studio

Run all commands below from the project root (`Codebase UI Updation`):

```powershell
cd "c:\Users\PwC\Desktop\Automation Projects\Advisory Bionic\Codebase UI Updation"
```

---

## Option 1: Run With Docker Compose (Multi-User / ~50 Users)

Starts `postgres`, `ai-gateway`, `api-1`, `api-2`, `worker`, and `nginx`.

### 1. First-time setup (`.env`)
Copy `.env.example` to `.env` and generate strong secrets (Docker Compose refuses to start if any of the 4 required variables is missing):

```powershell
Copy-Item .env.example .env
python -c "import secrets; [print(k, '=', secrets.token_urlsafe(32), sep='') for k in ('POSTGRES_PASSWORD','CTI_SECRETS_MASTER_KEY','CTI_BOOTSTRAP_PASSWORD','CTI_AI_GATEWAY_TOKEN','CTI_METRICS_TOKEN')]"
```

Paste the generated values into `.env` (and optionally add `GEMINI_API_KEY`).

> **Important `.env` rules:**
> - `CTI_BOOTSTRAP_PASSWORD` must be **at least 12 characters**, contain **3 of 4** classes (uppercase, lowercase, digit, symbol), and **must not contain `admin`**.
> - Avoid raw `$` in `.env` values (Docker Compose interpolates `$`); escape as `$$` if needed.
> - Do not wrap values in extra quotes or trailing spaces.

### 2. Build the frontend (if UI changed)
```powershell
Push-Location app_ui; npm.cmd ci; npm.cmd run build; Pop-Location
```

### 3. Start the stack
Ensure **Docker Desktop** is running, then:

```powershell
docker compose up --build -d
```

If port `8080` is already in use on your machine, either stop the old stack or pick another port:

```powershell
# Option A: stop older stack holding 8080
docker compose -p codebasesynchronizeddeployment down
docker compose up -d

# Option B: run on port 8081 (or set CTI_HTTP_PORT=8081 in .env)
$env:CTI_HTTP_PORT = "8081"
docker compose up -d
```

### 4. Verify & open
```powershell
docker compose ps
Invoke-RestMethod http://localhost:8080/api/ready
Invoke-RestMethod http://localhost:8080/api/auth/providers
```

Open **`http://localhost:8080`** (or `http://localhost:8081`) and sign in with:
- **Username:** `admin` (or `CTI_BOOTSTRAP_ADMIN_USER`)
- **Password:** your `CTI_BOOTSTRAP_PASSWORD` from `.env` (you will be forced to change it on first login)

### 5. Common Docker operations
```powershell
# Rebuild & restart after code changes (no full scratch rebuild needed)
docker compose up --build -d api-1 api-2 worker

# Tail logs
docker compose logs -f api-1 api-2 worker

# Restart without rebuilding (e.g. after editing .env)
docker compose up -d

# Stop containers (keeps database & workspace volumes)
docker compose down

# Stop and WIPE all database & workspace data (destructive!)
docker compose down -v
```

### 6. Production HTTPS & PostgreSQL backups
- **TLS/HTTPS:** Mount certificates at `/etc/nginx/certs/` and uncomment the port `443` server block in `deploy/nginx.conf`. Set `CTI_COOKIE_SECURE=1` in `.env`.
- **Backup DB (Linux/WSL/Git Bash):**
  ```bash
  PG_CONTAINER=codebaseuiupdation-postgres-1 ./deploy/backup_postgres.sh
  ```
- **Restore DB:**
  ```bash
  PG_CONTAINER=codebaseuiupdation-postgres-1 ./deploy/restore_postgres.sh /var/backups/cti_advisory/<file>.sql.gz
  ```

---

## Option 2: Run Without Docker (Local Windows / Dev)

### 1. Activate Python environment & build UI
```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements-server.txt
Push-Location app_ui; npm.cmd ci; npm.cmd run build; Pop-Location
```

### 2. Set required environment variables
There are no hardcoded default passwords or encryption keys. Set them for your shell session:

```powershell
$env:CTI_BOOTSTRAP_PASSWORD = "YourStrong!Password#2026"
$env:CTI_SECRETS_MASTER_KEY = "replace-with-a-random-32-byte-secret"
$env:CTI_DATABASE_URL = "sqlite:///data/sync_state.db"
$env:CTI_COOKIE_SECURE = "0"
```

### 3. Start the API server (serves built React UI + API)
```powershell
python server_main.py --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`**.

### 4. (Optional) Start the scheduled background worker
In a second PowerShell window with the same environment variables:

```powershell
python worker_main.py --daily-hour 5 --poll-seconds 60
```

### 5. (Optional) Frontend live-reload dev server
```powershell
Push-Location app_ui; npm.cmd run dev; Pop-Location
```

### 6. (Optional) Standalone CLI pipeline commands
```powershell
python main.py --check
python main.py --hours 24
python main.py --process-reviewed
python main.py --refresh-reports
```

---

## Verification, Tests & Security Checks

```powershell
# Python unit, integration, red-team, and production-ops tests
python -m unittest discover -p "test_*.py" -q

# Security lint on backend/core code
.\.venv\Scripts\ruff.exe check --select S src app_backend server_main.py worker_main.py

# Frontend vulnerability audit & build
Push-Location app_ui; npm.cmd audit; npm.cmd run build; Pop-Location
```

---

## Useful API Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health` | Public | Container liveness check |
| `GET /api/ready` | Public | Database readiness check (`postgresql` / `sqlite`) |
| `GET /api/auth/providers` | Public | Reports local login & OIDC SSO status |
| `POST /api/auth/logout-all` | Authenticated + CSRF | Revokes all active sessions for the user |
| `GET /api/learning/status` | Authenticated | View continuous learner stats & feedback count |
| `POST /api/learning/reset` | Admin + CSRF | Clear/roll back continuous learning state |
| `GET /api/metrics` | Admin or `X-Metrics-Token` | Prometheus-format operational metrics |

---

## Quick Troubleshooting

- **`required variable CTI_BOOTSTRAP_PASSWORD is missing a value`** — Populate `CTI_BOOTSTRAP_PASSWORD` in `.env`.
- **`ValueError: Password must be at least 12 characters long`** — Use a password of 12+ chars with 3 of 4 character classes (no `admin` substring), then run `docker compose up -d`.
- **`failed to connect to the docker API`** — Start Docker Desktop and wait until the engine shows running.
- **`Bind for 0.0.0.0:8080 failed: port is already allocated`** — Stop the container using `8080` or set `$env:CTI_HTTP_PORT = "8081"`.
- **Browser shows stale UI after rebuild** — Hard-refresh with `Ctrl+Shift+R`.
