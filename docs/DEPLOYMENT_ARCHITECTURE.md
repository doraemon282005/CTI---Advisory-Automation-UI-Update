# Multi-User Synchronized Deployment Architecture (`Codebase Synchronized Deployment`)

## 1. Deployment Stack & Data Flow

```text
  [Analysts' Browsers]
           |  HTTPS / SSE
           v
  [Nginx Reverse Proxy] (deploy/nginx.conf, proxy_buffering off for /api/jobs/events)
     |             |
     v             v
  [API-1]       [API-2]        (server_main.py / FastAPI, stateless except local SSE loop)
     |             |
     +------+------+-------+
            |              |
            v              v
  [PostgreSQL 16+]   [Shared Org Storage Volume (/app/shared_data)]
   - users / sessions      - orgs/<org_id>/workspace (inventory, templates, workbooks, DOCX/PDF)
   - orgs / memberships
   - org_secrets (encrypted)
   - advisories (optimistic `version` lock)
   - published_advisories (daily + master audit ledger)
   - org_job_locks (distributed single-flight per org)
   - distributed_jobs (cross-instance progress & cancel flag)
            ^
            |
     [Background Worker] (worker_main.py - 05:00 scheduled scans)
            |
            v  HTTP JSON (Sanitized text only; zero inventory.xlsx mounted)
  [Isolated AI Gateway] (Dockerfile.ai-gateway -> src/ai_worker.py --http)
            |
            v  HTTPS (Gemini / OpenAI)
```

## 2. Concurrency & Synchronization Guarantees

1. **Optimistic Concurrency on Advisory Edits & Approvals (`409 version_conflict`)**:
   - Every advisory row stored in PostgreSQL (`advisories` table in `src/db_backend.py`) carries an incrementing integer `version`.
   - `ReviewAdvisoriesView.tsx` sends each row's `version` inside `PATCH /api/advisories/{date}` and `POST /api/advisories/{date}/{advisory_id}/approve`.
   - If Analyst B saves after Analyst A loaded the row, `update_advisory_optimistic` rejects Analyst A's stale update, surfaces `ConcurrencyConflictError` as HTTP `409 Conflict`, and the UI automatically reloads the latest server state.
2. **Distributed Per-Org Scan Lock**:
   - `org_job_locks` prevents `api-1`, `api-2`, or `worker` from launching overlapping `run_daily` or `process_reviewed` jobs for the same `org_id`.
3. **Shared Encrypted Credentials (`SyncSecretsStore`)**:
   - Per-org API keys (`GEMINI_API_KEY`, `INOREADER_PASS`, etc.) are encrypted via `CTI_SECRETS_MASTER_KEY` and stored in `org_secrets`, so every API replica and worker sees the same credentials without Windows Credential Manager.
4. **Hard Container AI Boundary**:
   - `Dockerfile.ai-gateway` runs `read_only: true` with no volume mount for `/app/shared_data` or `inventory.xlsx`, enforcing physical isolation alongside prompt-level scrubbing.

## 3. Running Locally vs Synchronized Docker Deployment

- **Synchronized Local Verification (Windows + SQLite WAL)**:
  Set `CTI_DATABASE_URL=sqlite:///C:/path/to/sync_state.db` or pass `--db-url` / `app_data_dir` and run `python server_main.py --host 127.0.0.1 --port 8000`.
- **Full Multi-Container Business Deployment**:
  Set `POSTGRES_PASSWORD`, `CTI_SECRETS_MASTER_KEY`, `CTI_AI_GATEWAY_TOKEN`, and `GEMINI_API_KEY`, then run:
  ```powershell
  docker compose up --build -d
  ```
  Verify readiness with `GET http://localhost:8080/api/ready`.

5. **Cross-Thread & Cross-Process Org Write Lock (`acquire_org_write_lock` + PG `pg_advisory_lock`)**:
   - Every workbook, template, settings, and advisory mutation serializes under `acquire_org_write_lock` (`msvcrt.locking` on Windows / `fcntl.flock` on Linux + PG advisory lock) and overlays authoritative `SyncDatabase` rows (`updated_by`, `updated_at`, `version`) before rewriting Excel so concurrent edits to *different* advisories never clobber each other.
6. **Live Cross-Replica SSE & UI Auto-Sync**:
   - `JobRunner.sse_stream()` polls `distributed_jobs` when `sync_db` is configured so all connected browsers receive real-time progress across `api-1`, `api-2`, and `worker`.
   - `ReviewAdvisoriesView.tsx` polls every 10s when clean (`dirtyCount === 0`) and displays a non-destructive reload banner when unsaved local edits conflict with newer server revisions.
