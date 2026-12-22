# Deploying CTI Advisory Studio on Vercel + Neon (PostgreSQL)

Yes — the app is ready to deploy on **Vercel** (React SPA + Python FastAPI Serverless Function via `api/index.py` and `vercel.json`) paired with **Neon** serverless PostgreSQL.

---

## 1. What Was Adapted for Vercel + Neon

- **Serverless Entrypoint**: [api/index.py](file:///c:/Users/PwC/Desktop/Automation%20Projects/Advisory%20Bionic/Codebase%20UI%20Updation/api/index.py) configures `/tmp/cti_shared_data` (the only writable path on Vercel) and exports the FastAPI `app`.
- **Routing & Build**: [vercel.json](file:///c:/Users/PwC/Desktop/Automation%20Projects/Advisory%20Bionic/Codebase%20UI%20Updation/vercel.json) builds `app_ui/dist` for CDN static hosting and routes `/api/*` to `/api/index`.
- **Python Dependencies**: Root [requirements.txt](file:///c:/Users/PwC/Desktop/Automation%20Projects/Advisory%20Bionic/Codebase%20UI%20Updation/requirements.txt) includes all FastAPI, `psycopg[binary]`, `psycopg-pool`, and `cryptography` packages so Vercel installs them automatically.
- **Neon & PgBouncer Compatibility** ([db_backend.py](file:///c:/Users/PwC/Desktop/Automation%20Projects/Advisory%20Bionic/Codebase%20UI%20Updation/src/db_backend.py)):
  - Automatically reads `CTI_DATABASE_URL`, `DATABASE_URL`, or `POSTGRES_URL` (Neon's default env vars).
  - Disables `psycopg` prepared statements automatically on `-pooler` URLs and validates idle connections (handling Neon compute auto-suspend).
  - Uses `1..4` pool connections in Vercel (`VERCEL=1`) and uses `DATABASE_URL_UNPOOLED` / `POSTGRES_URL_NON_POOLING` (if set) for session advisory locks.
- **Cold-Start File Persistence (`org_files` table)**: Uploaded `inventory.xlsx`, `Team Mapping.xlsx`, watchlists, templates, and `config.json` are saved to Neon PostgreSQL and automatically hydrated to `/tmp` on cold starts.
- **Inline Job Execution**: When `VERCEL=1`, `JobRunner.start_job()` runs inline instead of spawning a background thread (which serverless platforms freeze after returning HTTP responses).
- **Scheduled Scans Endpoint**: `GET` / `POST /api/cron/daily-scan` authenticated with `Authorization: Bearer <CRON_SECRET>` triggers `run_due_scans_tick()`.

---

## 2. Important Limitations on Vercel Serverless

1. **Function Timeout**:
   - Vercel Hobby caps serverless functions at **60s** (Pro supports **300s+**). A full daily scan with many RSS items + NVD + Gemini calls can exceed 60s.
   - **Recommended for 50 users**: Use Vercel Pro (`maxDuration: 300`), **or** run `worker_main.py` on a small always-on container (Render / Railway / Fly.io / VM) pointing at the **same Neon `DATABASE_URL`** for scheduled/heavy scans while Vercel serves the UI + API!
2. **Generated Daily Reports (`.xlsx` / `.docx` / `.pdf`)**:
   - Uploaded inputs (`inventory.xlsx`, templates, `config.json`) persist in Neon (`org_files`), and advisory rows/approvals/learning persist in Neon (`advisories`, `published_advisories`, `continuous_learning_state`).
   - Generated report downloads written to `/tmp` live only on that warm function instance until exported to external object storage (S3 / Vercel Blob / R2).

---

## 3. Step-by-Step Deployment

### Step 1: Create the Neon Database
1. Create a project in [Neon](https://neon.tech) (PostgreSQL 16).
2. Copy both connection strings from the Neon dashboard:
   - **Pooled connection string** (`-pooler...sslmode=require`) → `DATABASE_URL`
   - **Direct (unpooled) connection string** → `DATABASE_URL_UNPOOLED`

### Step 2: Generate Secrets Locally
```powershell
python -c "import secrets; [print(k, '=', secrets.token_urlsafe(32), sep='') for k in ('CTI_SECRETS_MASTER_KEY','CTI_BOOTSTRAP_PASSWORD','CTI_METRICS_TOKEN','CRON_SECRET')]"
```

### Step 3: Deploy to Vercel
Install the Vercel CLI (`npm i -g vercel`) or connect your GitHub repo in the Vercel dashboard (with **Root Directory** set to `Codebase UI Updation` if pushing the multi-folder workspace, or `/` if pushing a repo containing `Codebase UI Updation` at root).

Add these **Environment Variables** in Vercel Project Settings (**Production & Preview**):

| Variable | Value |
|---|---|
| `DATABASE_URL` | Neon **pooled** `postgresql://...?sslmode=require` |
| `DATABASE_URL_UNPOOLED` | Neon **direct** `postgresql://...?sslmode=require` |
| `CTI_SECRETS_MASTER_KEY` | 32+ char generated secret |
| `CTI_BOOTSTRAP_PASSWORD` | 12+ char strong password (3 of 4 classes, no `admin`) |
| `CTI_METRICS_TOKEN` | Generated secret for `/api/metrics` |
| `CRON_SECRET` | Generated secret for `/api/cron/daily-scan` |
| `CTI_ENV` | `production` |
| `CTI_SERVER_MODE` | `1` |
| `CTI_COOKIE_SECURE` | `1` |
| `GEMINI_API_KEY` | *(Optional)* Your Gemini API key |

Deploy from `Codebase UI Updation`:
```powershell
cd "c:\Users\PwC\Desktop\Automation Projects\Advisory Bionic\Codebase UI Updation"
npx vercel login
npx vercel --prod
```

### Step 4: Verify Live Deployment
```powershell
Invoke-RestMethod https://<your-app>.vercel.app/api/ready
```
Expect `{"status": "ready", "db_backend": "postgresql"}`. Open `https://<your-app>.vercel.app/` and log in as `admin` with `CTI_BOOTSTRAP_PASSWORD`.

### Step 5: Optional Vercel Cron for Daily Scans
To trigger daily scans automatically via Vercel Cron, add a `crons` block to `vercel.json` (Vercel automatically sends `Authorization: Bearer $CRON_SECRET`):
```json
"crons": [
  { "path": "/api/cron/daily-scan", "schedule": "0 5 * * *" }
]
```
*(Or run `worker_main.py` on any external host/container connected to the same `DATABASE_URL` + `CTI_SECRETS_MASTER_KEY` + `CTI_BOOTSTRAP_PASSWORD`.)*
