# CTI Advisory Surveillance — Technical Handover Guide

## 1. Architecture Map

| Layer | Directory / Module | Responsibility |
|---|---|---|
| Core config & TLS | `src/config.py`, `src/net.py` | Layered config (`config.json` + env + in-memory secrets), `truststore` OS cert store injection, SSRF URL guard, secret redaction |
| Collection & intake | `src/inoreader_client.py`, `src/manual_intake.py` | Paginated Inoreader stream fetch, ClientLogin refresh, retries (1s/2s), `Manual_Advisory_Links_YYYY-MM-DD.xlsx` + direct URL/text intake |
| Inventory & watchlists | `src/inventory_manager.py` | Application inventory matching (title / +-200 char body context), Telecom & Vendor watchlists (`du`, `F5`, ambiguous all-caps rules) |
| AI & rule triage | `src/ai_evaluator.py` | Gemini -> optional OpenAI (`allow_openai=True`) -> deterministic rules; translation, sanitization, `(Base)` severity defaults, digest detection |
| Deduplication | `src/advisory_deduplicator.py`, `src/text_utils.py`, `src/cache_db.py` | Canonical URLs, SimHash (3-shingles, <=3 bits), TF-IDF, lifecycle gates, LLM adjudication (>0.85), sticky SQLite pair memory, lossless cluster split |
| Threat enrichment | `src/intel_fetcher.py`, `src/tenable_client.py` | Official vendor link discovery/prioritization, HTML metadata parsing, NVD (V4.0->3.1->3.0->2), CISA KEV, FIRST EPSS (24h cache), Tenable |
| Team routing & emails | `src/team_router.py` | `Team Mapping.xlsx` triggers, count/type qualifiers, keywords, `Cyber Defence Center (CDC)` fallback, Vi Threat Intel email drafts |
| Reporting | `src/excel_exporter.py`, `src/report_content.py`, `src/detailed_report_generator.py`, `src/pdf_exporter.py`, `src/template_builder.py` | 4 daily workbooks (Rules A-D), embedded report tabs (label-mapped, growing/shrinking CVE table, Distribution block), Word reports (+ digest mode), ReportLab PDFs |
| Review & learning | `src/advisory_editor.py`, `src/relevance_model.py`, `src/workspace_manager.py`, `src/workspace_validator.py` | Structured edit validation, approval tied to source set, Naive Bayes learning tracker (>=5 Selected & >=5 Rejected), workspace validation & backups |
| Orchestration & CLI | `src/pipeline.py`, `src/diagnostics.py`, `main.py` | `run_daily`, `process_reviewed`, `refresh_reports`, `--check`, `--now`, `--hours`, `--force`, `--dry-run-merges` |
| Desktop backend & UI | `app_backend/`, `app_ui/`, `desktop/launcher.py` | PBKDF2 (310k) auth + sessions + audit log, RBAC `services.py`, `api.py` route table, FastAPI (`server.py`) & stdlib (`dev_server.py`), React SPA (incl. Org Picker & per-user org membership management), PyWebView launcher |
| Multi-organization isolation | `src/org_manager.py`, `src/config.py`, `app_backend/secrets_store.py`, `app_backend/job_runner.py` | Strict `org_id` regex (`^[a-z0-9][a-z0-9_-]{1,40}$`), org-root path/symlink containment, reversible `default` -> `vil` migration, empty non-VIL onboarding, per-org keyring (`cti/<org_id>/<KEY>`), per-org `OrgJobManager` locks, `--org` CLI flag |

## 2. Database Tables
- Per-org (`%LOCALAPPDATA%\CTIAdvisoryStudio\orgs\<org_id>\data\advisory_cache.db`): `processed_advisories`, `pair_decisions`, `sent_ledger`
- Global auth (`%LOCALAPPDATA%\CTIAdvisoryStudio\data\auth.db`): `users`, `organizations`, `user_org_memberships`, `sessions` (with `active_org_id`), `audit_log`

## 3. External Integrations & Known Constraints
- **Inoreader**: Requires valid credentials **and** active RSS/Atom feed subscriptions on that account (use OPML export/import when migrating accounts).
- **NVD API 2.0**: Paced at 0.7s with API key / 6.5s without; skips after 3 consecutive failures.
- **FIRST EPSS & CISA KEV**: Cached for 24h under `data/intel_cache/`.
- **Excel COM**: Automatically saves & closes open Excel workbooks on Windows before writing; falls back to `_retry_<timestamp>` if still locked.
