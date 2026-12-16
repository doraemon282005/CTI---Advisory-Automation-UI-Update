# Phase 1 Updated Audit: CTI Advisory Surveillance / CTI Advisory Studio

**Status:** Phase 1 gap fill implemented directly in `Codebase/` (no Git initialized per user instruction).

## Summary of Phase 1 Closures

| Area | Status | Key Files |
|---|---|---|
| TLS Corporate HTTPS Inspection (`truststore>=0.9`) & SSRF URL guard | **OK** | `requirements.txt`, `src/net.py`, `src/pipeline.py` |
| Starter Input Assets & Templates (`templates/` + root) | **OK** | `src/template_builder.py`, `src/create_sample_inventory.py`, `templates/*` |
| `Config(workspace_dir, secrets)`, `save_settings`, `report_tab_templates`, `review.require_approval_for_publication` | **OK** | `src/config.py` |
| CVE / Intel Enrichment (NVD V4.0->3.1->3.0->2, FIRST EPSS 24h cache, page metadata, official vendor link priority) | **OK** | `src/intel_fetcher.py`, `src/excel_exporter.py` |
| Grounded Word Content (`report_content.py`), Digest-mode Word Report, Template Header/Footer & Tool Rows Preservation | **OK** | `src/report_content.py`, `src/detailed_report_generator.py` |
| ReportLab PDF Export (`Advisory PDFs\`) | **OK** | `src/pdf_exporter.py`, `src/pipeline.py` |
| Excel Report Tabs (col-A label lookup, `report_tab_templates`, Patching CVE grow+shrink, IOCs & Distribution block, formula injection guard) | **OK** | `src/excel_exporter.py` |
| Team Routing & Vi Threat Intel Emails (`Team Mapping.xlsx`, triggers, count/type qualifiers, keywords, CDC fallback, reviewer edit preservation) | **OK** | `src/team_router.py`, `src/workspace_validator.py`, `src/workspace_manager.py` |
| Manual Advisory Links (`Manual_Advisory_Links_YYYY-MM-DD.xlsx` + direct URL/text intake + retry) | **OK** | `src/manual_intake.py`, `src/pipeline.py` |
| Structured Editor Validation & Source-Set-Tied Approval (`approve_advisory`, `load_day_records`, `save_review_updates`) | **OK** | `src/advisory_editor.py`, `src/pipeline.py` |
| CLI & Scripts (`--check`, `--now`, `run_now.bat`, `setup.bat`, `run_app.bat`, `main.py`, `commands.txt`, `LIFE_SAVER_PACK.txt`, `HANDOVER.md`) | **OK** | `src/diagnostics.py`, `src/pipeline.py`, `main.py`, `*.bat`, `commands.txt`, `LIFE_SAVER_PACK.txt`, `HANDOVER.md` |
| Auth (PBKDF2 310k, 1 admin + 7 analysts, forced first change, lockout, sessions, audit log), `services.py`, `api.py`, `dev_server.py` | **OK** | `app_backend/auth.py`, `app_backend/services.py`, `app_backend/api.py`, `app_backend/server.py`, `app_backend/dev_server.py`, `app_backend/server_paths.py` |
| React UI (Login, RunScan + Manual Intake, Review + Editor + Email Preview + Approval, Reports, Files, Settings, Users & Audit) | **OK** | `app_ui/src/*` (`npm.cmd run build` clean) |
| Unit & Integration Test Suites (`test_relevance_model.py` restored, `test_pipeline_routing.py` populated, `test_phase1_gap_fill.py` added) | **OK** | `test_*.py` |

## Phase 2: Multi-Organization Isolation (`vil` + others)

| Area | Status | Key Files |
|---|---|---|
| Org ID validation & strict org-root/symlink path containment | **OK** | `src/org_manager.py`, `src/config.py` |
| Reversible migration of `workspaces\default` -> `orgs\vil` + rollback helper | **OK** | `src/org_manager.py` |
| Empty onboarding for new non-VIL orgs (zero VIL fallback for templates, watchlists, inventory, Team Mapping, cache, prompts, secrets) | **OK** | `src/org_manager.py`, `src/pipeline.py`, `app_backend/services.py` |
| Per-org Windows Credential Manager namespacing (`cti/<org_id>/<KEY>`) | **OK** | `app_backend/secrets_store.py` |
| Server-derived session org + `user_org_memberships` RBAC + `cross_org_denied` / `org_switched` audit logs | **OK** | `app_backend/auth.py`, `app_backend/api.py`, `app_backend/server.py`, `app_backend/dev_server.py` |
| Per-org single-flight job locks (`OrgJobManager`) | **OK** | `app_backend/job_runner.py` |
| React UI Org Picker, Top Bar Org Switcher, Add Organization, & User Org Membership Management | **OK** | `app_ui/src/views/OrgPicker.tsx`, `app_ui/src/views/Users.tsx`, `app_ui/src/components/TopStatusBar.tsx`, `app_ui/src/App.tsx` |
| CLI `--org <id>` (default `vil`) | **OK** | `src/pipeline.py` |
| Phase 2 Multi-Org Isolation Tests | **OK** | `test_phase2_multi_org.py` |


## Phase 3: Hybrid Python + Rust Extension (`cti_core`)

| Area | Status | Key Files |
|---|---|---|
| `--profile` per-stage profiler (`logs\profile.json`) | **OK** | `src/pipeline.py`, `test_phase3_profile.py` |
| `CTI_USE_RUST` auto-detect bridge + pure-Python fallback | **OK** | `src/rust_bridge.py`, `src/diagnostics.py` |
| Order 1: URL canonicalisation, SimHash, Hamming, title norm, sentence dedup | **OK (source + Python parity fallback; awaiting `rustc` on host to compile wheel)** | `rust/cti_core/src/text_dedup.rs`, `src/text_utils.py`, `src/advisory_deduplicator.py` |
| Order 2: Stage-1 inventory/watchlist Aho-Corasick matcher | **OK (source + Python parity fallback; awaiting `rustc` on host to compile wheel)** | `rust/cti_core/src/stage1_match.rs`, `src/inventory_manager.py` |
| Order 3: Tokio + Reqwest (`rustls-tls-native-roots`) concurrent HTTP & paced NVD | **OK (source + Python parity fallback; awaiting `rustc` on host to compile wheel)** | `rust/cti_core/src/http_enrich.rs`, `src/net.py`, `src/intel_fetcher.py`, `src/inoreader_client.py` |
| Order 4: Bulk Excel (`rust_xlsxwriter`) | **Skipped per profiling** (`export_daily_tabs_word_pdf` is template cloning / Word / PDF) | `src/excel_exporter.py` |
| Build script, PyInstaller spec, Inno Setup integration & Parity Suite | **OK** | `build/build_windows.ps1`, `build/cti_advisory_studio.spec`, `build/installer.iss`, `test_phase3_rust_parity.py` |

## Rectifications & Published Advisories Tracking

| Area | Status | Key Files |
|---|---|---|
| `require_approval_for_publication` publication gate (without overwriting `Summary` `Selected`), preserve tabs/approval/routing on edit/merge | **OK** | `src/pipeline.py`, `src/excel_exporter.py` |
| NVD cache TTL (7d hit / 24h miss) & thread-local pooled HTTP sessions for AI evaluator | **OK** | `src/intel_fetcher.py`, `src/ai_evaluator.py` |
| `select_workspace` non-VIL isolation guard | **OK** | `app_backend/services.py` |
| Separate Daily & Master `Published Advisories` sheets (`Daily_Published_Advisories_YYYY-MM-DD.xlsx` + `Master_Published_Advisories.xlsx`) with `Approved By/At` & `Published By/At` | **OK** | `src/excel_exporter.py`, `src/pipeline.py`, `src/config.py`, `app_backend/services.py`, `app_ui/src/*`, `test_published_advisories.py` |

## Phase 4: Speed of Advisory Creation

| Area | Status | Key Files |
|---|---|---|
| Pre-triage clustering + batched LLM triage + `triage_cache` + `triage_model`/`report_model` split | **OK** | `src/pipeline.py`, `src/ai_evaluator.py`, `src/cache_db.py`, `src/config.py`, `app_backend/services.py` |
| Overlapped enrichment/routing + `HTTPAdapter` connection pooling | **OK** | `src/pipeline.py`, `src/inoreader_client.py`, `src/intel_fetcher.py`, `src/ai_evaluator.py` |
| Daily bulk EPSS CSV.gz cache, 30d NVD `"Analyzed"` TTL, incremental `lastModStartDate` NVD sync | **OK** | `src/intel_fetcher.py` |
| Cached `.docx` template prototypes, parallel Word/PDF export, incremental manual workbook writes | **OK** | `src/detailed_report_generator.py`, `src/excel_exporter.py`, `src/pipeline.py` |
| Benchmarks & Phase 4 Test Suite | **OK** | `docs/PERF.md`, `test_phase4_speed.py` |

## Answer 2 Hardening: AI / Asset Registry Isolation & Containerization

| Area | Status | Key Files |
|---|---|---|
| Minimal `AIConfigView` + zero `matched_app`/`inventory.xlsx` exposure in LLM prompts | **OK** | `src/ai_gateway.py`, `src/ai_evaluator.py`, `src/config.py`, `src/pipeline.py` |
| Pre-LLM DLP scrubber (`scrub_confidential_text`: private IPs, internal hosts, emails, paths, secrets) | **OK** | `src/ai_gateway.py` |
| Isolated zero-asset AI worker (`stdin`/`stdout` & HTTP microservice) + `Dockerfile.ai-gateway` | **OK** | `src/ai_worker.py`, `src/ai_gateway.py`, `Dockerfile.ai-gateway`, `test_ai_isolation.py` |


## Simultaneous Multi-User Synchronization Hardening

| Area | Status | Key Files |
|---|---|---|
| Per-org cross-thread + OS byte/flock write lock (`acquire_org_write_lock`) & PG `pg_advisory_lock` | **OK** | `src/org_manager.py`, `src/db_backend.py`, `src/pipeline.py`, `app_backend/services.py` |
| Postgres automatic connection health-check & reconnect (`_ensure_pg_conn`) | **OK** | `src/db_backend.py` |
| Authoritative DB-first record overlay (`list_daily_advisories`, `updated_by`, `updated_at`, `version`) + concurrent distinct-row safety | **OK** | `src/db_backend.py`, `src/pipeline.py` |
| Cross-replica live SSE polling from `distributed_jobs` (`JobRunner.sse_stream`) | **OK** | `app_backend/job_runner.py` |
| React UI `Refresh` button, live 10s sync poll with unsaved-edit conflict banner, & `vN · user` badges | **OK** | `app_ui/src/types.ts`, `app_ui/src/views/ReviewAdvisoriesView.tsx`, `app_ui/src/components/AdvisoryDetailDrawer.tsx` |
| Batched SQLite `mark_seen_many` + 30s `busy_timeout` + Docker Compose healthchecks/restarts | **OK** | `src/cache_db.py`, `docker-compose.yml`, `test_synchronized_deployment.py` |

## Single-Click Executable & Rolling 24h Window

| Area | Status | Key Files |
|---|---|---|
| Rolling `now - 24h -> now` default across UI, API, CLI, and `run_daily.bat` | **OK** | `app_ui/src/views/DailyScanView.tsx`, `app_backend/server.py`, `app_backend/api.py`, `app_backend/services.py`, `src/pipeline.py`, `run_daily.bat`, `test_pipeline_scan_window.py` |
| Single-click standalone `--onefile` executable (`CTI Advisory Studio.exe`) + sidecar `.env` multi-user support + isolated `--smoke-test` | **OK** | `desktop/launcher.py`, `build/cti_advisory_studio.spec`, `build/build_windows.ps1` |
