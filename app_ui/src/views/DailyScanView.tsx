import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  FilePlus2,
  Loader2,
  Play,
  RefreshCw,
  Square,
  Terminal,
} from "lucide-react";
import { api } from "../api";
import { Button, Card, cn } from "../components/ui";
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
  const [endAtNow, setEndAtNow] = useState<boolean>(true);
  const [logFilter, setLogFilter] = useState<"ALL" | "WARN_ERR">("ALL");
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [copiedLogs, setCopiedLogs] = useState<boolean>(false);

  const [manualUrl, setManualUrl] = useState<string>("");
  const [manualText, setManualText] = useState<string>("");
  const [manualNotes, setManualNotes] = useState<string>("");
  const [manualType, setManualType] = useState<string>("");
  const [manualBusy, setManualBusy] = useState<boolean>(false);
  const [manualNotice, setManualNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (autoScroll) {
      logEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [job.logs.length, autoScroll]);

  const running = job.status === "running";
  const inoreaderReady = workspace?.providers.inoreader.configured;
  const activeStageIndex = STAGES.findIndex((s) => s.key === job.stage);

  const filteredLogs = useMemo(() => {
    if (logFilter === "ALL") return job.logs;
    return job.logs.filter((l) => l.level === "WARNING" || l.level === "ERROR");
  }, [job.logs, logFilter]);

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

  const handleCopyLogs = () => {
    if (!filteredLogs.length) return;
    navigator.clipboard?.writeText(filteredLogs.map((l) => l.line).join("\n"));
    setCopiedLogs(true);
    setTimeout(() => setCopiedLogs(false), 1800);
  };

  const result = job.job_type === "run_daily" && job.status === "completed" ? job.result : null;
  const warningsCount = Array.isArray(result?.save_warnings) ? result!.save_warnings.length : 0;

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      {!inoreaderReady && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <div className="flex items-center gap-2.5">
            <AlertCircle className="h-4 w-4 shrink-0 text-amber-400" />
            <span>
              Inoreader API credentials are not configured yet. Configure your App ID, App Key, and Token/Login before
              running a live daily scan.
            </span>
          </div>
          <Button size="xs" variant="warn" onClick={onGoToSettings}>
            Configure API Keys
          </Button>
        </div>
      )}

      {/* Main Scan Control Card */}
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Daily Threat Intelligence Surveillance</h2>
            <p className="mt-1 text-xs text-slate-400">
              Collects Inoreader security feeds, matches application inventory & watchlists, triages via Gemini/rules,
              deduplicates events, enriches CVEs, and stages daily review workbooks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {running ? (
              <Button variant="danger" size="md" onClick={onCancelJob}>
                <Square className="h-3.5 w-3.5 fill-current" /> Cancel Run
              </Button>
            ) : (
              <>
                <Button
                  variant="secondary"
                  size="md"
                  onClick={handleRefresh}
                  title="Re-enrich existing daily & master workbooks without fetching Inoreader"
                >
                  <RefreshCw className="h-3.5 w-3.5" /> Refresh Reports
                </Button>
                <Button variant="primary" size="md" onClick={handleStart}>
                  <Play className="h-3.5 w-3.5 fill-current" /> Run Daily Scan
                </Button>
              </>
            )}
          </div>
        </div>

        {/* Scan Options */}
        <div className="mt-5 flex flex-wrap items-center gap-4 border-t border-slate-800/90 pt-4 text-xs">
          <div className="flex items-center gap-2">
            <label className="font-medium text-slate-300">Scan Window (hrs):</label>
            <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#0B111B] p-1">
              {[24, 48, 72].map((preset) => (
                <button
                  key={preset}
                  onClick={() => {
                    setHours(preset);
                    if (preset === 24) setEndAtNow(true);
                  }}
                  disabled={running}
                  className={cn(
                    "rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold transition",
                    hours === preset
                      ? "bg-cyan-600 text-white"
                      : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                  )}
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
                className="ml-1 w-16 rounded border border-slate-700 bg-[#111927] px-2 py-1 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-1.5 text-slate-300 transition hover:border-slate-700">
            <input
              type="checkbox"
              checked={force}
              disabled={running}
              onChange={(e) => setForce(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
            />
            <span className="font-medium">Rebuild Today (--force)</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-1.5 text-slate-300 transition hover:border-slate-700">
            <input
              type="checkbox"
              checked={dryRun}
              disabled={running}
              onChange={(e) => setDryRun(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
            />
            <span className="font-medium">Dry-Run Merges</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-1.5 text-slate-300 transition hover:border-slate-700">
            <input
              type="checkbox"
              checked={endAtNow}
              disabled={running}
              onChange={(e) => setEndAtNow(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
            />
            <span className="font-medium">
              Past {hours}h up to Now{" "}
              <span className="font-mono text-[11px] text-cyan-300">
                ({endAtNow ? `now − ${hours}h → now` : `00:00 − ${hours}h → today 00:00`})
              </span>
            </span>
          </label>
        </div>

        {err && (
          <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs font-medium text-rose-200">
            {err}
          </div>
        )}

        {/* Stage Stepper & Progress */}
        <div className="mt-5">
          <div className="flex items-center justify-between text-xs font-medium">
            <span className="text-slate-300">{job.message || "Ready to scan"}</span>
            <span className="font-mono font-semibold text-cyan-300">{job.percent}%</span>
          </div>
          <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className={cn(
                "h-full transition-all duration-300",
                job.status === "failed"
                  ? "bg-rose-500"
                  : job.status === "cancelled"
                  ? "bg-amber-500"
                  : job.status === "completed"
                  ? "bg-emerald-500"
                  : "bg-cyan-500"
              )}
              style={{ width: `${job.percent}%` }}
            />
          </div>

          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
            {STAGES.map((st, idx) => {
              const isDone = job.status === "completed" || (activeStageIndex >= 0 && idx < activeStageIndex);
              const isCurrent = running && st.key === job.stage;
              return (
                <div
                  key={st.key}
                  className={cn(
                    "flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition",
                    isCurrent
                      ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                      : isDone
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                      : "border-slate-800 bg-[#0B111B]/70 text-slate-500"
                  )}
                >
                  {isCurrent ? (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-cyan-400" />
                  ) : isDone ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-slate-800 font-mono text-[10px] font-bold text-slate-400">
                      {idx + 1}
                    </span>
                  )}
                  <span className="truncate">{st.label}</span>
                </div>
              );
            })}
          </div>
        </div>
      </Card>

      {/* Summary KPI Cards */}
      {result && (
        <div className="animate-fade-in space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Latest Scan Telemetry</h3>
            {!result.dry_run && (
              <Button variant="success" size="sm" onClick={onGoToReview}>
                Review Staged Advisories <ArrowRight className="h-3.5 w-3.5" />
              </Button>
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
              <div key={kpi.label} className="rounded-xl border border-slate-800/90 bg-[#111927] p-3.5 shadow-sm">
                <div className="text-[11px] font-medium text-slate-400">{kpi.label}</div>
                <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-100">{kpi.val}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {job.status === "failed" && job.error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200">
          <div className="font-semibold text-rose-100">Pipeline Run Failed</div>
          <div className="mt-1 font-mono text-[11px]">{job.error}</div>
        </div>
      )}

      {/* Split Workspace: Live Pipeline Console + Manual Advisory Intake */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Live Log Console */}
        <div className="flex flex-col overflow-hidden rounded-xl border border-slate-800/90 bg-[#070B12] shadow-lg lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0D1422] px-4 py-2.5 text-xs">
            <div className="flex items-center gap-2 font-semibold text-slate-200">
              <Terminal className="h-4 w-4 text-cyan-400" />
              Live Pipeline Console
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                {filteredLogs.length} lines
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setLogFilter(logFilter === "ALL" ? "WARN_ERR" : "ALL")}
                className={cn(
                  "rounded border px-2 py-0.5 text-[10px] font-medium transition",
                  logFilter === "WARN_ERR"
                    ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                    : "border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700"
                )}
              >
                {logFilter === "WARN_ERR" ? "Warnings/Errors Only" : "All Levels"}
              </button>
              <button
                type="button"
                onClick={() => setAutoScroll((v) => !v)}
                className={cn(
                  "rounded border px-2 py-0.5 text-[10px] font-medium transition",
                  autoScroll
                    ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-700 bg-slate-800 text-slate-400"
                )}
              >
                Auto-scroll
              </button>
              <button
                type="button"
                onClick={handleCopyLogs}
                disabled={filteredLogs.length === 0}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-300 hover:bg-slate-700 disabled:opacity-40"
              >
                {copiedLogs ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                {copiedLogs ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
          <div className="h-80 flex-1 overflow-y-auto p-4 font-mono text-[11px] leading-relaxed">
            {filteredLogs.length === 0 ? (
              <div className="text-slate-500">
                {job.logs.length === 0
                  ? "Waiting for scan or export execution logs..."
                  : "No warning or error entries recorded."}
              </div>
            ) : (
              filteredLogs.map((entry, idx) => (
                <div
                  key={idx}
                  className={cn(
                    "py-0.5",
                    entry.level === "ERROR"
                      ? "text-rose-400"
                      : entry.level === "WARNING"
                      ? "text-amber-300"
                      : "text-slate-300"
                  )}
                >
                  {entry.line}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        </div>

        {/* Manual Advisory Intake */}
        <form
          onSubmit={handleManualSubmit}
          className="flex flex-col justify-between space-y-3 rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg lg:col-span-5"
        >
          <div className="space-y-3">
            <div className="flex items-start gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
                <FilePlus2 className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-100">Manual Advisory Intake</h3>
                <p className="text-xs text-slate-400">
                  Submit a URL or raw bulletin text through normalization, AI/rule triage, dedup, and staging.
                </p>
              </div>
            </div>

            {manualNotice && (
              <div
                className={cn(
                  "rounded-lg border px-3 py-2 text-xs font-medium",
                  manualNotice.type === "ok"
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                    : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                )}
              >
                {manualNotice.text}
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <input
                type="url"
                placeholder="https://vendor.example.com/advisory..."
                value={manualUrl}
                onChange={(e) => setManualUrl(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none sm:col-span-2"
              />
              <select
                value={manualType}
                onChange={(e) => setManualType(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#0B111B] px-2.5 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">Type: Auto</option>
                <option value="Actionable">Actionable</option>
                <option value="Patching">Patching</option>
                <option value="Information">Information</option>
              </select>
            </div>

            <textarea
              rows={5}
              placeholder="Optional pasted advisory / bulletin body..."
              value={manualText}
              onChange={(e) => setManualText(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />

            <input
              type="text"
              placeholder="Optional analyst context or escalation notes..."
              value={manualNotes}
              onChange={(e) => setManualNotes(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end border-t border-slate-800/80 pt-3">
            <Button
              type="submit"
              variant="primary"
              disabled={manualBusy || running || (!manualUrl.trim() && !manualText.trim())}
            >
              {manualBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FilePlus2 className="h-3.5 w-3.5" />}
              {manualBusy ? "Ingesting..." : "Ingest Manual Advisory"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
};
