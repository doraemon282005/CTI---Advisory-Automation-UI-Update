# Infrastructure Security Advisory & Vulnerability Automated Surveillance

Windows Python pipeline that pulls security news from Inoreader, keeps only items that affect
applications in the inventory, triages them with Gemini (or an optional OpenAI fallback, or a
deterministic rule engine), merges reports of the same event across sources, enriches them with
NVD / CISA KEV / Tenable / the source pages, and produces reviewer-friendly Excel workbooks,
embedded report tabs, branded Word reports and a learning model trained on reviewer decisions.

## Setup

Run these commands from the repository root in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path config.json)) { Copy-Item config.example.json config.json }
```

The checkout includes starter input files. Keep the following files in the repository root; the
Excel workbooks and Word template are intentionally git-ignored because they may contain
organization-specific information:

| File | Purpose |
|---|---|
| `inventory.xlsx` | Sheet `Application_Inventory`; replace the starter contents with the applications you operate. If missing, a 14-row starter is generated. |
| `Global Telecom List.xlsx` | Sheet `CTI Watchlist`, columns `Priority`, `Company / Operator` |
| `Vendor List.xlsx` | Sheet `Sheet1` |
| `Team Mapping.xlsx` | Sheet `Team Mapping` (`Team Name`, `Team Understanding`, `Advisory Types`, `Triggers`, `Keywords`, `Email Ask`) |
| `Advisory Formats.xlsx` | Tabs `Actionable1..7`, `Patching1..4`, `Information1` |
| `Detailed Advisory Report Format.docx` | Branded "VI Threat Intel" template (styles + 7 tables) |

`config.example.json` contains safe defaults and no credentials. Keep credentials out of
`config.json` and source control. Configure Windows User environment variables from PowerShell:

```powershell
[Environment]::SetEnvironmentVariable("INOREADER_APP_ID", "...", "User")
[Environment]::SetEnvironmentVariable("INOREADER_APP_KEY", "...", "User")
[Environment]::SetEnvironmentVariable("INOREADER_TOKEN", "...", "User") # or set INOREADER_EMAIL and INOREADER_PASSWORD
[Environment]::SetEnvironmentVariable("INOREADER_EMAIL", "...", "User")
[Environment]::SetEnvironmentVariable("INOREADER_PASSWORD", "...", "User")
[Environment]::SetEnvironmentVariable("GEMINI_API_KEY", "...", "User")
[Environment]::SetEnvironmentVariable("NVD_API_KEY", "...", "User")
[Environment]::SetEnvironmentVariable("TENABLE_ACCESS_KEY", "...", "User")
[Environment]::SetEnvironmentVariable("TENABLE_SECRET_KEY", "...", "User")
```

Open a new terminal (and restart VS Code if needed) after setting persistent User variables.
Inoreader credentials are required for live scans. Gemini, NVD, and Tenable credentials are
optional; without Gemini, evaluation uses deterministic rules. TLS certificate verification is
enabled by default.

OpenAI is never called unless `openai.enabled` is `true` **and** the evaluator is constructed with
`allow_openai=True`.

## Daily workflow

1. **Preflight check** with `.\.venv\Scripts\python.exe -m src.pipeline --check` (verifies imports, workspace files, SQLite, and provider reachability without printing secrets).
2. **Run a scan** with `.\run_daily.bat` (or `.\run_now.bat` / `.\.venv\Scripts\python.exe -m src.pipeline --now` for the last 24h ending now). It writes four workbooks into `reports\daily\YYYY-MM-DD\`:
   `Daily_Telecom_…`, `Daily_Vendor_…`, `Daily_Miscellaneous_…`, `Daily_Informational_…` (always created,
   even when empty), plus `reports\daily\Manual_Advisory_Links_YYYY-MM-DD.xlsx` (never overwritten). Everything is staged as `☑ Selected`.
   Running the scan again on the same day rebuilds that day's workbooks and reprocesses articles in the
   scan window; this replaces any analyst edits in those workbooks. Master archives and saved human
   duplicate decisions are kept.
3. **Analyst review** in Excel or the desktop app (`.\run_app.bat`): set `Review Decision` (`☐ Pending / ☑ Selected / ☒ Rejected`); for rows
   flagged as possible duplicates set `Duplicate Check` to `Same Event` or `Keep Separate`. Optionally add manual URLs to `Manual_Advisory_Links_YYYY-MM-DD.xlsx` (Col A URL, Col B Notes, Col C Type Override).
4. **Process the review** with `.\run_daily.bat --process-reviewed`: ingests pending/failed manual links, applies duplicate choices, routes internal teams via `Team Mapping.xlsx`, embeds `Report - …` tabs, creates Word reports (`Detailed Advisory Reports\`) and PDFs (`Advisory PDFs\`) for Selected non-LOW rows, writes `Daily_Published_Advisories_YYYY-MM-DD.xlsx` (`Published Advisories` sheet with `Approved By/At` and `Published By/At`), then updates the Master archives (`Master_Advisories.xlsx` + `Master_Published_Advisories.xlsx`) and the Learning Tracker.
   Pending rows stay pending (up to `pending_days`, default 7) and are re-checked against new reporting.

To scan automatically every day at 05:00 while signed in, register the optional Task Scheduler
task from the repository root with `.\schedule_task.ps1`. It runs as the current Windows user.
To change the schedule, use `.\schedule_task.ps1 -At "06:30"`.

Open workbooks are saved and closed through Excel COM before the pipeline modifies them; if a file is
still locked a `_retry_<timestamp>` copy is written and a warning is logged.

## Pipeline stages

| Stage | Module | Notes |
|---|---|---|
| Fetch | `inoreader_client.py` | Paginated, retry 1 s / 2 s, one ClientLogin refresh on 401/403, never substitutes sample data |
| Stage-1 filter | `inventory_manager.py` | Security signal required; title match or body match with signal within ±200 chars and no non-security cue |
| Routing | `pipeline.route_advisory` | Exclusive: Telecom watchlist → Vendor watchlist → Miscellaneous |
| Enrich + triage | `inoreader_client`, `ai_evaluator.py` | 8 enrichment / 4 evaluation workers; AI-rejected items kept as `UNASSESSED` + `Flagged` |
| Dedup / merge | `advisory_deduplicator.py` | Pair memory → heuristics → LLM adjudication (> 0.85) → flag for human |
| CVE enrichment | `excel_exporter.py`, `intel_fetcher.py`, `tenable_client.py` | NVD (V4.0→3.1→3.0→2) → Tenable → source text → fallback text |
| Outputs | `excel_exporter.py`, `detailed_report_generator.py` | Rules A–D workbook isolation, report tabs, Word reports |
| Learning | `relevance_model.py` | Naive Bayes; suggestions only after ≥ 5 Selected and ≥ 5 Rejected |

## Improvements beyond the specification

Detection / filtering

- **Vendor advisory IDs count as security signals** (`cisco-sa-…`, `RHSA-`, `GHSA-`, `DSA-`, `USN-`, `ZDI-`,
  `JSA`, `VMSA-`, `PAN-SA-`, `FG-IR-`, `ICSA-`), so terse PSIRT feed items are not missed.
- **Terse-item recovery**: items with < 300 chars and a security signal in the title are fetched in full
  and re-matched before being discarded.
- **Feature-launch headlines need a strong signal**: "X launches new vulnerability dashboard" no longer passes
  just because it contains the word "vulnerability".
- **Browser-extension rule tolerates footers**: a body-only "malicious Chrome extensions" link is ignored when
  the article carries a CVE (title-level matches are still rejected).
- **Alphanumeric short vendor names** (e.g. `F5`) match when they contain a digit and appear with the exact
  listed casing. The spec's "only `du`" rule would otherwise make F5 unroutable. `du` keeps its telecom-context rule.
- **Digest / newsletter detection** classifies roundups as Information and switches the Word report to digest mode.
- **CISA KEV promotion**: a Patching item whose CVE is in KEV becomes Actionable during the daily scan.
- **Headline-first vulnerability classification** (CWE → headline → body), so a path-traversal headline isn't
  classified as RCE because the body mentions RCE elsewhere.

Deduplication / merging

- **Canonical URL match** (scheme, `www.`/`amp.`, tracking params, fragments, trailing slash) is an immediate duplicate.
- **Syndication detection**: SimHash over word 3-shingles (≤ 3-bit distance on bodies ≥ 60 tokens) catches
  re-published copies under a different URL and title.
- **Site-suffix title normalisation** ("… | SecurityWeek") before title similarity.
- **Human decisions are sticky**: an automatic pair decision never overwrites a human one in SQLite.
- **Archived-advisory handling**: a new report of an already-archived event is suppressed when it adds nothing;
  otherwise it re-enters review as an `UPDATE` with an `Update Summary` (new CVEs, IOCs, versions, severity,
  status escalation, extra sources).
- **Earliest publication time is kept** for a cluster; the latest source time is tracked separately.
- **Escalation on merge**: advisory type (Information → Patching → Actionable) and routing
  (Miscellaneous → Vendor → Telecom) take the highest value of any member.
- **Lossless split**: every source reference stores a snapshot of its own evaluated fields, so
  `Keep Separate` restores each source exactly as it was triaged.
- **Sentence-level de-duplication** removes repeated sentences when feeds repeat the summary in the body.

## Implementation notes and deviations

- **CVE report fields**: unavailable CVE IDs, scores, attack vectors, and risk scores are left blank.
- **Detailed-report TTPs**: ATT&CK mappings are shown only when the source explicitly states the tactic and
  technique and the report can quote matching evidence; otherwise the section says "No relevant info found."
- **Detailed-report evidence**: products, versions, CVEs, indicators, summaries, and remediation statements are
  included only when present in the report's source text. Unsupported generic hunts, Sigma rules, tooling checks,
  compensating controls, and SecOps instructions are not invented; empty sections are marked "No relevant info found."
- **Detailed-report layout**: generated Word reports retain the supplied template's metadata fields, section hierarchy,
  and seven table schemas. Template sample values are replaced, and body text does not inherit direct bold formatting
  from the template's first list-item run.
- **NVD batching**: NVD API 2.0 accepts one `cveId` per request, so the "100 CVEs per call" batch is a paced series
  of requests (0.7 s with an API key, 6.5 s without, per NVD's published limits) backed by the 7-day/24-hour cache.
  After three consecutive NVD failures the remaining lookups are skipped for that run.
- **Model Suggestion / Relevance Score** are hidden columns as specified; unhide them in Excel to view.
- **Combined master**: `paths.master_excel` (`Master_Advisories.xlsx`) is written as a union of all categories and is
  the archive the deduplicator compares against (last 30 days). The three category masters are also written.
- **Severity defaults** (`9.8 / 8.2 / 5.5 / 3.5 (Base)`) are shown with the `(Base)` suffix so reviewers can tell an
  estimate from a real score; NVD/Tenable scores replace them automatically.
- **Gemini model name** is read from `gemini.model` (default `gemini-3.5-flash-lite` as specified). If the API returns
  404 the pipeline disables Gemini for the run and continues with rules; change the model name in `config.json` if needed.
- **Stand-in templates**: when the real `Advisory Formats.xlsx` / `Detailed Advisory Report Format.docx` are missing,
  structurally compatible stand-ins are generated under `data\templates\` (never in the project root). The Patching
  writer locates the Recommendation/References rows by their labels, and the Word generator adapts to each template
  table's column count, so the real templates should drop in without code changes.
- The deduplication decision log is `logs\advisory_deduplication.log` (one JSON line per decision).

## Tests

```bat
.\.venv\Scripts\python.exe -m unittest discover -s . -p "test_*.py"
```

All tests use mocked HTTP/LLM clients and do not require API credentials. Shared fakes live in
`tests_support.py`.


## Multi-Organization Support (Phase 2)

- Organizations are stored separately on disk at `%LOCALAPPDATA%\CTIAdvisoryStudio\orgs\<org_id>\` (`org_id` matches `^[a-z0-9][a-z0-9_-]{1,40}$`).
- **VIL (`vil`)** is the seeded default organization. On first run, any existing `%LOCALAPPDATA%\CTIAdvisoryStudio\workspaces\default` data is migrated reversibly to `orgs\vil` with a `.pre_vil_backup` folder and `.migration_manifest.json` (`src.org_manager.rollback_vil_migration`).
- Any newly created organization starts **empty** and never falls back to VIL templates, watchlists, inventories, team mappings, caches, or credentials. Admins must upload that org's own workspace files before running scans.
- Secrets are namespaced per org in Windows Credential Manager (`cti/<org_id>/<KEY>`).
- CLI defaults to `--org vil` so existing batch scripts continue to work; pass `--org <org_id>` to target another organization.

## Phase 3: Python + Rust Hybrid (`cti_core`)

- `--profile` flag writes per-stage wall-clock timings and top hotspots to `logs\profile.json`.
- `rust/cti_core/` provides a PyO3 + `maturin` Rust extension implementing:
  1. **Order 1:** `canonical_url`, `normalize_title`, `tokenize`, 64-bit `simhash`, `hamming`, `split_sentences`, `unique_sentences`, `merge_unique_sentences`, `article_sentence_overlap`.
  2. **Order 2:** Stage-1 inventory/watchlist matching via `aho-corasick` (`Stage1InventoryMatcher`, `Stage1WatchlistMatcher`, `has_security_signal`) with exact `+-200` char context, browser-extension, `du`, `F5`, and ambiguous ALL-CAPS rules.
  3. **Order 3:** Concurrent HTTP fetching & NVD batch lookups via `tokio` + `reqwest` (`rustls-tls-native-roots` OS cert store, verification ON, `1s`/`2s` retries, per-host pacing, NVD 0.7s/6.5s pacing and 3-failure circuit breaker).
- `src/rust_bridge.py` controls loading via `CTI_USE_RUST` (`auto` default, `1` require Rust, `0` force pure-Python fallback).
- Excel template cloning, Excel COM, Word `.docx` generation, ReportLab PDFs, PyWebView, and FastAPI stay in Python (profiling showed `rust_xlsxwriter` is not needed for daily staged export vs styled template cloning).
- `build/build_windows.ps1`, `build/cti_advisory_studio.spec`, and `build/installer.iss` automatically build and bundle `cti_core` when `cargo` + `maturin` are installed.

## Phase 4: Speed & Caching

- **Pre-triage clustering & batched triage:** Deterministic duplicate clusters (canonical URL, SimHash `<= 3`, or primary CVE + product) are grouped before LLM triage and evaluated in batches (`gemini.triage_batch_size`, default `5`), with SQLite `triage_cache` reuse across runs.
- **Model split:** Optional `gemini.triage_model` (triage/adjudication) and `gemini.report_model` (merged/detailed report text) in `config.json`, defaulting to `gemini.model`.
- **Intel caching:** 24h bulk CISA KEV & bulk EPSS CSV.gz cache (`data/intel_cache/`), 30-day TTL for `"Analyzed"` NVD CVEs, and cached `.docx` template prototypes with parallel Word/PDF export. See `docs/PERF.md` for before/after benchmarks.

## Single-Click Desktop Application & Rolling 24h Window

- **Rolling 24-Hour Scan Window:** Running a daily scan for the past 24 hours (`Run Daily Scan` in UI, `.\run_daily.bat`, or `python -m src.pipeline`) defaults to `now - 24h -> now` from that exact moment back 24 hours (pass `--midnight` in CLI or uncheck the UI checkbox for midnight-aligned runs).
- **Single-Click `.exe` (`CTI Advisory Studio.exe`):** Double-click `CTI Advisory Studio.exe` (or `dist\CTI Advisory Studio.exe`) to launch the full desktop app with zero terminal setup. Optionally place a `.env` file beside the `.exe` with `CTI_DATABASE_URL` or `CTI_REMOTE_SERVER_URL` to connect multiple team workstations to the same shared database/server.
