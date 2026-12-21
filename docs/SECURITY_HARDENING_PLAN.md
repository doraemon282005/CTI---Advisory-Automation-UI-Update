# Cybersecurity & Red-Teaming Protection Plan (CTI Advisory Studio)

This document tracks the implemented defenses (Phases 1–2) and the remaining enterprise/red-team roadmap for deploying CTI Advisory Studio to ~50 concurrent analysts.

---

## 1. Implemented Protections (Phases 1 & 2)

| Threat / OWASP Category | Control Implemented | Key File(s) |
|---|---|---|
| **Hardcoded / default credentials** (A07) | Zero hardcoded passwords in `AuthStore` (`CTI_BOOTSTRAP_PASSWORD` required on empty DB; `CTI_BOOTSTRAP_ANALYST_COUNT=0` in prod). `docker-compose.yml` uses `${VAR:?...}` required vars. `SyncSecretsStore` & `ai_worker.py` fail fast on missing/placeholder secrets. | `app_backend/auth.py`, `app_backend/secrets_store.py`, `src/ai_worker.py`, `docker-compose.yml` |
| **Brute-force / Credential stuffing / PBKDF2 DoS** (A07) | Per-account lockout (5 attempts / 300s), Nginx `limit_req` (`10r/m` on `/api/auth/login`), and in-app `_SlidingWindowRateLimiter` (`CTI_LOGIN_RATE_LIMIT`, HTTP `429` + `Retry-After`). | `app_backend/auth.py`, `app_backend/server.py`, `deploy/nginx.conf` |
| **Username enumeration** (A07) | Dummy PBKDF2-HMAC-SHA256 verification for unknown/disabled accounts equalizes response timing and returns identical generic error text (`"Invalid username or password"`). | `app_backend/auth.py` |
| **Session hijacking / fixation / leaks** (A07) | Fresh `secrets.token_urlsafe(32)` per login, SHA-256 hashed in DB, `HttpOnly; SameSite=Lax; Secure` cookies, URL query-string tokens rejected by default, 12h absolute TTL + 30m idle timeout (`last_seen_at`), `POST /api/auth/logout-all`, automatic revocation of other sessions on password change and all sessions on admin reset/disable. | `app_backend/auth.py`, `app_backend/api.py`, `app_backend/server.py`, `app_ui/src/api.ts` |
| **CSRF** (A01) | Double-submit cookie (`cti_csrf` + `X-CSRF-Token` verified with `hmac.compare_digest`) enforced on all cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` requests. | `app_backend/server.py`, `app_ui/src/api.ts` |
| **XSS / Clickjacking / MIME / Cross-origin leaks** (A03/A05) | Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` on `/api/`. | `app_backend/server.py`, `deploy/nginx.conf` |
| **SQL injection & formula injection** (A03) | Parameterized SQL queries across `SyncDatabase`, `AuthStore`, and `CacheDB`; Excel formula-injection neutralization (`=`, `+`, `-`, `@`). | `src/db_backend.py`, `src/cache_db.py`, `src/excel_exporter.py` |
| **SSRF & path traversal** (A10/A01) | Private/loopback/link-local IP blocking in `validate_safe_url`; strict `org_id` regex + symlink/root containment in `resolve_within_root`; `/api/os/open-path` disabled when `CTI_SERVER_MODE=1`. | `src/net.py`, `src/org_manager.py`, `app_backend/server_paths.py`, `app_backend/services.py` |
| **AI data exfiltration & container compromise** (LLM06) | Zero-asset `read_only: true` `ai-gateway` container with no inventory/DB mounts, DLP scrubber (`scrub_confidential_text`), token auth required on non-loopback bind, 2 MB body cap. Proprietary `*.xlsx`/`*.docx`/`data/` excluded from API/worker Docker images. | `Dockerfile.ai-gateway`, `Dockerfile.api`, `Dockerfile.worker`, `src/ai_worker.py`, `src/ai_gateway.py` |
| **Observability, persistent scheduling & DR** | Persistent `worker_runs` table (migration v4) with exponential retry backoff + SSRF-safe `CTI_ALERT_WEBHOOK_URL`, `X-Request-ID` correlation + optional JSON access logs (`CTI_LOG_FORMAT=json`), gated Prometheus `/api/metrics`, `GET /api/learning/status` + admin rollback `POST /api/learning/reset`, `.env.example`, and checksummed `deploy/backup_postgres.sh` / `restore_postgres.sh`. | `worker_main.py`, `src/db_backend.py`, `app_backend/server.py`, `app_backend/services.py`, `.env.example`, `deploy/backup_postgres.sh`, `deploy/restore_postgres.sh` |
| **Enterprise SSO readiness** | Optional OIDC Authorization Code + PKCE helper (`src/sso_oidc.py`) and `GET /api/auth/providers` discovery endpoint (disabled until `CTI_OIDC_*` env vars are set). | `src/sso_oidc.py`, `app_backend/server.py` |
| **Frontend supply chain** (A06) | Upgraded `vite` (`8.4.4`) and `@vitejs/plugin-react`; `npm audit` reports **0 vulnerabilities**. | `app_ui/package.json`, `app_ui/package-lock.json` |
| **Multi-replica DB reliability & locking** | `psycopg_pool.ConnectionPool` support, dedicated autocommit PG connection for `org_advisory_lock`, `schema_migrations` tracking, DB-backed `ContinuousLearner` merge under lock, `least_conn` Nginx balancing. | `src/db_backend.py`, `src/continuous_learner.py`, `deploy/nginx.conf` |

---

## 2. Phase 3 Red-Team & Enterprise Roadmap (Remaining Items)

1. **Identity & MFA**
   - Integrate enterprise **SSO/OIDC or SAML 2.0** (Entra ID / Okta / Keycloak) with mandatory MFA; retire local passwords for human users (keep break-glass admin only).
   - Remove `'unsafe-inline'` from `CSP` `script-src` by serving `window.__CTI_APP_TOKEN__` via a separate script endpoint or cookie only (with nonces).
2. **Network & Transport Security**
   - Enable TLS 1.2+/1.3 + HSTS in `deploy/nginx.conf` (redirect `:80` → `:443`).
   - Isolate `ai-net` (`internal: true` where possible, explicit egress allowlist to LLM APIs only) and add mTLS between `api`/`worker` and `ai-gateway`.
   - Deploy a WAF (Cloudflare / Azure WAF / ModSecurity CRS) in front of Nginx if exposed beyond VPN.
3. **LLM / Prompt-Injection Red-Teaming**
   - Treat all fetched RSS/HTML advisory text as untrusted data with strict delimiter framing, output JSON schema validation, and deterministic severity/KEV guardrails so prompt injection cannot downgrade critical exploits or forge IOCs/links.
   - Add continuous automated prompt-injection test cases in CI.
4. **Object Storage, Scheduler & Backups**
   - Move generated `.xlsx`/`.docx`/`.pdf` artifacts from shared POSIX volume to S3/Azure Blob/MinIO with per-org prefixes and signed short-lived downloads.
   - Replace in-memory `worker_main.py` scheduling with a persistent PG-backed scheduler/queue (retries, backoff, dead-letter, failure alerts).
   - Automate daily encrypted PostgreSQL backups + PITR and run quarterly restore drills.
5. **Continuous Security Testing & Observability**
   - Initialize a single Git repository, pin Python deps (`pip-compile` / `uv.lock`), and add CI gates: `pytest`/`unittest` (incl. live PG), `ruff`, `semgrep`, `pip-audit`, `npm audit`, `trivy`, SBOM generation (`syft`).
   - Run **OWASP ZAP** (authenticated baseline + active scan via `zap.yaml`) and **Nuclei** against staging before go-live, plus an annual external red-team/pentest.
   - Ship structured JSON logs and audit events to SIEM (Sentinel / Splunk) with alerts on `cross_org_denied`, `login_locked`, `csrf_failed`, `role` escalation, and secret changes.

---

## 3. Red-Team Test Matrix (Automated in `test_red_team.py`)

- [x] Cross-org IDOR: User in Org A tries `X-Org-Id: evil_other_org` → verified `403` + `cross_org_denied` audit entry.
- [x] Broken auth: Replay logged-out cookie/token, query-string `?session=`, and pre-password-change token → verified `401`.
- [x] CSRF: Submit `POST` with valid `cti_session` cookie and missing/mismatched `X-CSRF-Token` → verified `403 csrf_failed`.
- [x] Credential stuffing: Rapid logins from one IP → verified `429` (`_SlidingWindowRateLimiter`) and account lockout after 5 bad passwords.
- [x] SSRF: Submit `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:8090`, `file://`, `javascript:` → verified blocked.
- [x] File upload abuse: Embedded VBA macro (`vbaProject.bin`), zip path traversal (`../`), zip bomb (compression ratio >100:1), spoofed non-ZIP `.xlsx` → verified rejected in `validate_ooxml_safety()`.
- [x] Prompt injection & DLP: Delimiter escape `</untrusted_advisory>`, private IP/email/path leakage, KEV/CVSS>=9.0 severity downgrade attempt → verified sanitized and clamped to `CRITICAL`/`HIGH`.
- [x] Spreadsheet formula injection: Inject `=CMD|' /C calc'!A0`, `+1+1`, `-2+3`, `@SUM(1+1)`, `\t=1+1`, `\r=1+1` → verified neutralized with leading `'`.
- [x] AI Gateway fail-closed: Non-loopback bind without strong `CTI_AI_GATEWAY_TOKEN` → verified refused (`RuntimeError`).
- [x] Server-mode OS isolation: `/api/os/open-path` with `CTI_SERVER_MODE=1` → verified `403`.
