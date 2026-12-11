# Phase 4 Performance Report — Speed of Advisory Creation

Benchmark workload: **24 matched feed articles** representing **8 unique advisories** (3 duplicate sources per event) across `run_daily --profile` and `process_reviewed --profile`, with mocked HTTP/LLM sessions (`6000` RPM in-test pacing to isolate pipeline + orchestration overhead; real Gemini API rate-limit impact is noted separately).

## Before vs. After Measurements

| Metric / Stage | Before Phase 4 | After Phase 4 (Cold) | After Phase 4 (Warm Cache) | Notes |
|---|---:|---:|---:|---|
| **`run_daily` total wall time** | `1.016s` | `0.600s` (**-41.0%**) | — | CPU + orchestration only (mocked 0 ms HTTP/LLM) |
| **`run_daily` LLM API calls** | `32` calls | `2` calls (**-93.8%**) | `0` new calls (**-100%**) | Pre-triage clustering + batched triage (`triage_batch_size=5`) + `triage_cache` |
| **`deduplicate` stage time** | `0.412s` | `0.057s` (**-86.2%**) | — | Pre-triage clustering reduces downstream $O(N^2)$ pair checks & skips redundant merged LLM summaries |
| **Estimated real Gemini 12 RPM wait (`run_daily`)** | ~`160s` (`32 × 5s`) | ~`10s` (`2 × 5s`) | `0s` (`8` cache hits) | Dominates live run wall time |
| **`process_reviewed` (`export_daily_tabs_word_pdf`)** | `1.291s` | `1.214s` (**-6.0%**) | — | Cached `.docx` template prototypes + parallel Word/PDF generation (`ThreadPoolExecutor(4)`) |

*(Note: Total `process_reviewed` wall time moved from `2.068s` to `2.609s` in this run because it now also writes the new `Daily_Published_Advisories_YYYY-MM-DD.xlsx` and `Master_Published_Advisories.xlsx` tracking workbooks added alongside Phase 4.)*

## Implemented Optimizations

1. **Pre-triage filtering & clustering before LLM (`src/pipeline.py`, `src/ai_evaluator.py`):**
   - Deterministic pre-filter (`_reject_non_actionable_context`) runs before any LLM call.
   - Deterministic pre-triage clustering groups same-event articles (canonical URL match, SimHash `<= 3` bits on bodies `>= 60` tokens, or identical primary CVE + product + lifecycle stage, while honoring sticky human `Keep Separate` decisions in SQLite) before calling Gemini. Cluster siblings keep full per-source snapshots in `source_references` for lossless splitting.
2. **Batched triage, tighter prompts, split models, & SQLite `triage_cache` (`src/ai_evaluator.py`, `src/cache_db.py`, `src/config.py`):**
   - `evaluate_batch` triages up to `gemini.triage_batch_size` (default `5`) items per Gemini call.
   - `triage_cache` in `advisory_cache.db` caches LLM triage payloads by `(canonical_url, content_hash)` (7-day TTL).
   - Optional `gemini.triage_model` (triage + adjudication) vs. `gemini.report_model` (merged summary + detailed report ATT&CK extraction), both defaulting to `gemini.model`.
3. **Overlapped enrichment & pooled HTTP (`src/pipeline.py`, `src/inoreader_client.py`, `src/intel_fetcher.py`):**
   - Enriched articles pass straight into `route_advisory` as each `as_completed` future finishes.
   - `HTTPAdapter(pool_connections=16, pool_maxsize=16)` configured on `InoreaderClient`, `AdvisoryIntelFetcher`, and thread-local `SecurityAIEvaluator` sessions.
4. **Bulk EPSS & incremental/long-TTL NVD cache (`src/intel_fetcher.py`):**
   - `load_bulk_epss()` downloads and caches `epss_scores-current.csv.gz` (24-hour TTL) for $O(1)$ EPSS lookups; `load_cisa_kev()` and `load_bulk_epss()` pre-warm once per live run.
   - NVD cache applies a 30-day TTL for stable `"Analyzed"`/`"Modified"` CVEs (vs. 7-day general hit / 24-hour miss), plus `refresh_nvd_modified_since()` for incremental `lastModStartDate`/`lastModEndDate` updates.
5. **Cached `.docx` template prototypes, parallel Word/PDF export, & incremental manual writes (`src/detailed_report_generator.py`, `src/excel_exporter.py`, `src/pipeline.py`):**
   - `DetailedAdvisoryReportGenerator` caches raw template bytes and extracted prototype XML once per instance instead of re-reading from disk per advisory.
   - `ExcelExporter.embed_report_tabs` renders Word `.docx` and PDF reports concurrently (`ThreadPoolExecutor(max_workers=4)`) for Selected non-LOW rows.
   - `ingest_manual_item` rewrites only the affected category/informational daily workbook(s).
