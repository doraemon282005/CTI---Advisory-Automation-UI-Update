import React, { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Play,
  RefreshCw,
  Square,
  Terminal,
} from "lucide-react";
import { api } from "../api";
import type { JobState, WorkspaceInfo } from "../types";

interface Props {
  job: JobState;
  workspace: WorkspaceInfo | null;
  onRunDaily: (opts: { hours?: number; force: boolean; dry_run_merges: boolean; end_at_now?: boolean }) => Promise<void>;
  onRefreshReports: () => Promise<void>;
  onCancelJob: () => Promise<void>;
  onGoToReview: () => void;
  onGoToSettings: () => void;
}

const STAGES: { key: string; label: string }[] = [
  { key: "fetch", label: "Fetch" },
  { key: "inventory_match", label: "Inventory Match" },
  { key: "enrich", label: "Enrich" },
  { key: "ai_triage", label: "AI Triage" },
  { key: "deduplicate", label: "Deduplicate" },
  { key: "cve_enrich", label: "CVE Enrich" },
  { key: "export", label: "Export" },
];

export const DailyScanView: React.FC<Props> = ({
  job,
  workspace,
  onRunDaily,
  onRefreshReports,
  onCancelJob,
  onGoToReview,
  onGoToSettings,
}) => {
  const [hours, setHours] = useState<number>(24);
  const [force, setForce] = useState<boolean>(false);
  const [dryRun, setDryRun] = useState<boolean>(false);
  const [endAtNow, setEndAtNow] = useState<boolean>(false);
  const [manualUrl, setManualUrl] = useState<string>("");
  const [manualText, setManualText] = useState<string>("");
  const [manualNotes, setManualNotes] = useState<string>("");
  const [manualType, setManualType] = useState<string>("");
  const [manualBusy, setManualBusy] = useState<boolean>(false);
  const [manualNotice, setManualNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [job.logs.length]);

  const running = job.status === "running";
  const inoreaderReady = workspace?.providers.inoreader.configured;
  const activeStageIndex = STAGES.findIndex((s) => s.key === job.stage);

  const handleStart = async () => {
    setErr(null);
    try {
      await onRunDaily({ hours, force, dry_run_merges: dryRun, end_at_now: endAtNow });
    } catch (e: any) {
      setErr(e?.message || "Failed to start scan");
    }
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualUrl.trim() && !manualText.trim()) return;
    setManualBusy(true);
    setManualNotice(null);
    try {
      const res = await api.manualIntake({
        url: manualUrl.trim(),
        text: manualText.trim(),
        notes: manualNotes.trim(),
        type_override: manualType,
      });
      setManualNotice({
        type: "ok",
        text: `Ingested '${res.record.advisory_heading || res.record.advisory_id}' into ${res.record.route} queue.`,
      });
      setManualUrl("");
      setManualText("");
      setManualNotes("");
      setManualType("");
    } catch (ex: any) {
      setManualNotice({ type: "err", text: ex?.message || "Manual intake failed" });
    } finally {
      setManualBusy(false);
    }
  };

  const handleRefresh = async () => {
    setErr(null);
    try {
      await onRefreshReports();
    } catch (e: any) {
      setErr(e?.message || "Failed to refresh reports");
    }
  };

  const result = job.job_type === "run_daily" && job.status === "completed" ? job.result : null;
  const warningsCount = Array.isArray(result?.save_warnings) ? result!.save_warnings.length : 0;

  return (
    <div className="mx-auto max-w-[1440px] space-y-6 px-5 py-6">
      {!inoreaderReady && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          <div className="flex items-center gap-2.5">
            <AlertCircle className="h-5 w-5 shrink-0 text-amber-600" />
            <span>
              Inoreader API credentials are not configured yet. Configure your App ID, App Key, and Token/Login before
              running a live daily scan.
            </span>
          </div>
          <button
            onClick={onGoToSettings}
            className="rounded-lg bg-amber-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-700"
          >
            Configure API Keys
          </button>
        </div>
      )}

      {/* Main Scan Control Card */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-navy-900">Daily Threat Intelligence Surveillance</h2>
            <p className="mt-1 text-sm text-slate-600">
              Fetches Inoreader security feeds, matches your application inventory & watchlists, triages with AI/rules,
              deduplicates events, enriches CVEs, and stages daily review workbooks.
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            {running ? (
              <button
                onClick={onCancelJob}
                className="inline-flex items-center gap-2 rounded-xl bg-rose-600 px-5 py-3 text-sm font-semibold text-white shadow-sm hover:bg-rose-700"
              >
                <Square className="h-4 w-4 fill-current" /> Cancel Run
              </button>
            ) : (
              <>
                <button
                  onClick={handleRefresh}
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm font-semibold text-slate-700 hover:bg-slate-50"
                  title="Re-enrich existing daily & master workbooks without fetching Inoreader"
                >
                  <RefreshCw className="h-4 w-4" /> Refresh Reports
                </button>
                <button
                  onClick={handleStart}
                  className="inline-flex items-center gap-2 rounded-xl bg-navy-800 px-6 py-3 text-sm font-semibold text-white shadow-sm hover:bg-navy-700"
                >
                  <Play className="h-4 w-4 fill-current" /> Run Daily Scan
                </button>
              </>
            )}
          </div>
        </div>

        {/* Scan Options */}
        <div className="mt-5 flex flex-wrap items-center gap-5 border-t border-slate-100 pt-4 text-sm">
          <div className="flex items-center gap-2">
            <label className="font-medium text-slate-700">Scan Window (hours):</label>
            <div className="flex items-center gap-1">
              {[24, 48, 72].map((preset) => (
                <button
                  key={preset}
                  onClick={() => setHours(preset)}
                  disabled={running}
                  className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                    hours === preset
                      ? "bg-navy-800 text-white"
                      : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                  }`}
                >
                  {preset}h
                </button>
              ))}
              <input
                type="number"
                min={1}
                max={720}
                value={hours}
                disabled={running}
                onChange={(e) => setHours(Math.max(1, Number(e.target.value) || 24))}
                className="ml-1 w-20 rounded-md border border-slate-300 px-2 py-1 text-xs font-medium"
              />
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={force}
              disabled={running}
              onChange={(e) => setForce(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-navy-800"
            />
            <span className="text-xs font-medium">Rebuild Today (--force)</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={dryRun}
              disabled={running}
              onChange={(e) => setDryRun(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-navy-800"
            />
            <span className="text-xs font-medium">Dry-Run Merges (no workbook writes)</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={endAtNow}
              disabled={running}
              onChange={(e) => setEndAtNow(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-navy-800"
            />
            <span className="text-xs font-medium">Include Today (--now)</span>
          </label>
        </div>

        {err && <div className="mt-4 rounded-lg bg-rose-50 px-4 py-2.5 text-xs font-medium text-rose-700">{err}</div>}

        {/* Stage Stepper */}
        <div className="mt-6">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-600">
            <span>{job.message || "Ready to scan"}</span>
            <span>{job.percent}%</span>
          </div>
          <div className="mt-1.5 h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full transition-all duration-300 ${
                job.status === "failed"
                  ? "bg-rose-500"
                  : job.status === "cancelled"
                  ? "bg-amber-500"
                  : job.status === "completed"
                  ? "bg-emerald-500"
                  : "bg-navy-800"
              }`}
              style={{ width: `${job.percent}%` }}
            />
          </div>

          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
            {STAGES.map((st, idx) => {
              const isDone =
                job.status === "completed" || (activeStageIndex >= 0 && idx < activeStageIndex);
              const isCurrent = running && st.key === job.stage;
              return (
                <div
                  key={st.key}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${
                    isCurrent
                      ? "border-navy-700 bg-navy-800/5 text-navy-900"
                      : isDone
                      ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                      : "border-slate-200 bg-slate-50 text-slate-500"
                  }`}
                >
                  {isCurrent ? (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-navy-800" />
                  ) : isDone ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                  ) : (
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-slate-200 text-[10px] font-bold text-slate-600">
                      {idx + 1}
                    </span>
                  )}
                  <span className="truncate">{st.label}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Summary KPI Cards */}
      {result && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-800">Latest Scan Summary</h3>
            {!result.dry_run && (
              <button
                onClick={onGoToReview}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700"
              >
                Review Staged Advisories <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {[
              { label: "Fetched", val: result.fetched ?? 0 },
              { label: "In Window", val: result.in_window ?? 0 },
              { label: "Matched", val: result.matched ?? 0 },
              { label: "Deduplicated Records", val: result.records ?? 0 },
              { label: "Suppressed", val: result.suppressed ?? 0 },
              { label: "Warnings", val: warningsCount + (result.web_fetch_failures || 0) },
            ].map((kpi) => (
              <div key={kpi.label} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="text-xs font-medium text-slate-500">{kpi.label}</div>
                <div className="mt-1 text-2xl font-bold text-navy-900">{kpi.val}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {job.status === "failed" && job.error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">
          <div className="font-bold">Run Failed</div>
          <div className="mt-1 font-mono">{job.error}</div>
        </div>
      )}

      {/* Live Log Console */}
      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950 text-slate-100 shadow-sm">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5 text-xs text-slate-400">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <Terminal className="h-4 w-4 text-sky-400" />
            Live Pipeline Console
          </div>
          <span>{job.logs.length} lines</span>
        </div>
        <div className="h-64 overflow-y-auto p-4 font-mono text-xs leading-relaxed">
          {job.logs.length === 0 ? (
            <div className="text-slate-500">Waiting for scan execution logs...</div>
          ) : (
            job.logs.map((entry, idx) => (
              <div
                key={idx}
                className={
                  entry.level === "ERROR"
                    ? "text-rose-400"
                    : entry.level === "WARNING"
                    ? "text-amber-300"
                    : "text-slate-200"
                }
              >
                {entry.line}
              </div>
            ))
          )}
          <div ref={logEndRef} />
        </div>
      </div>

      {/* Manual Advisory Intake */}
      <form onSubmit={handleManualSubmit} className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-navy-900">Manual Advisory Intake</h3>
            <p className="text-xs text-slate-500">
              Submit a URL and/or pasted security bulletin text through normalization, AI/rule triage, dedup, and staging.
            </p>
          </div>
          <button
            type="submit"
            disabled={manualBusy || running || (!manualUrl.trim() && !manualText.trim())}
            className="rounded-lg bg-navy-800 px-4 py-2 text-xs font-semibold text-white hover:bg-navy-700 disabled:opacity-50"
          >
            {manualBusy ? "Ingesting..." : "Ingest Manual Advisory"}
          </button>
        </div>
        {manualNotice && (
          <div
            className={`rounded-lg px-3 py-2 text-xs font-medium ${
              manualNotice.type === "ok" ? "bg-emerald-50 text-emerald-800" : "bg-rose-50 text-rose-800"
            }`}
          >
            {manualNotice.text}
          </div>
        )}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <input
            type="url"
            placeholder="https://vendor.example.com/advisory..."
            value={manualUrl}
            onChange={(e) => setManualUrl(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
          />
          <select
            value={manualType}
            onChange={(e) => setManualType(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs"
          >
            <option value="">Type Override (Auto)</option>
            <option value="Actionable">Actionable</option>
            <option value="Patching">Patching</option>
            <option value="Information">Information</option>
          </select>
        </div>
        <textarea
          rows={3}
          placeholder="Optional pasted article / bulletin text..."
          value={manualText}
          onChange={(e) => setManualText(e.target.value)}
          className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
        />
        <input
          type="text"
          placeholder="Optional analyst notes..."
          value={manualNotes}
          onChange={(e) => setManualNotes(e.target.value)}
          className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
        />
      </form>
    </div>
  );
};
