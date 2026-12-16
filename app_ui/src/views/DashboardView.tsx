import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Brain,
  CheckCircle2,
  Database,
  FileBarChart2,
  Play,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api";
import { Badge, Button, Card, EmptyState, SeverityBadge, SkeletonBlock, cn } from "../components/ui";
import type { DailyAdvisoriesPayload, JobState, ViewTab, WorkspaceInfo } from "../types";

interface Props {
  workspace: WorkspaceInfo | null;
  job: JobState;
  onNavigate: (tab: ViewTab) => void;
}

const SEV_COLORS: Record<string, string> = {
  CRITICAL: "#F43F5E",
  HIGH: "#F97316",
  MEDIUM: "#F59E0B",
  LOW: "#10B981",
  UNASSESSED: "#64748B",
};

const STREAM_COLORS: Record<string, string> = {
  Telecom: "#06B6D4",
  Vendor: "#38BDF8",
  Miscellaneous: "#818CF8",
  Informational: "#64748B",
};

export const DashboardView: React.FC<Props> = ({ workspace, job, onNavigate }) => {
  const [latestDate, setLatestDate] = useState<string>("");
  const [latestPayload, setLatestPayload] = useState<DailyAdvisoriesPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  const loadLatest = useCallback(async () => {
    setLoading(true);
    try {
      const datesRes = await api.getAdvisoryDates();
      const firstDate = datesRes.dates[0] || "";
      setLatestDate(firstDate);
      if (firstDate) {
        const adv = await api.getAdvisories(firstDate);
        setLatestPayload(adv);
      } else {
        setLatestPayload(null);
      }
    } catch {
      // Unauthenticated or empty state handled cleanly in UI
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadLatest();
  }, [loadLatest, workspace?.org_id, workspace?.workspace_dir, job.status]);

  const severityChartData = useMemo(() => {
    const map = workspace?.cache_stats?.by_severity || {};
    const ordered = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNASSESSED"];
    return ordered.map((sev) => ({
      name: sev,
      count: Number(map[sev] || 0),
    }));
  }, [workspace]);

  const streamChartData = useMemo(() => {
    const recs = latestPayload?.records || [];
    const counts = { Telecom: 0, Vendor: 0, Miscellaneous: 0, Informational: 0 };
    for (const r of recs) {
      if (r.category === "telecom") counts.Telecom += 1;
      else if (r.category === "vendor") counts.Vendor += 1;
      else if (r.category === "miscellaneous") counts.Miscellaneous += 1;
      else if (r.category === "informational") counts.Informational += 1;
    }
    return Object.entries(counts).map(([name, count]) => ({ name, count }));
  }, [latestPayload]);

  const attentionRecords = useMemo(() => {
    const recs = latestPayload?.records || [];
    return recs
      .filter(
        (r) =>
          r.severity === "CRITICAL" ||
          r.severity === "HIGH" ||
          r.initial_triage === "Flagged" ||
          r.duplicate_candidate_ids.length > 0
      )
      .slice(0, 6);
  }, [latestPayload]);

  const model = workspace?.relevance_model;
  const modelTarget = model?.min_required ?? 5;
  const selPct = Math.min(100, Math.round(((model?.selected_count ?? 0) / Math.max(1, modelTarget)) * 100));
  const rejPct = Math.min(100, Math.round(((model?.rejected_count ?? 0) / Math.max(1, modelTarget)) * 100));

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      {/* Quick Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-[#111927] px-5 py-4 shadow-lg shadow-black/20">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold text-slate-100">
              {(workspace?.org_id || "vil").toUpperCase()} Security Operations Overview
            </h2>
            {job.status === "running" ? (
              <Badge label={`Running: ${job.stage} (${job.percent}%)`} tone="warn" />
            ) : (
              <Badge label={latestDate ? `Latest Scan: ${latestDate}` : "Awaiting First Scan"} tone="accent" />
            )}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Live posture telemetry sourced directly from SQLite cache, asset watchlists, and latest daily workbooks.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={loadLatest} disabled={loading}>
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
            Refresh
          </Button>
          <Button variant="secondary" onClick={() => onNavigate("review")}>
            <ShieldAlert className="h-3.5 w-3.5 text-cyan-400" />
            Review Queue
          </Button>
          <Button variant="primary" onClick={() => onNavigate("scan")}>
            <Play className="h-3.5 w-3.5 fill-current" />
            Run Daily Scan
          </Button>
        </div>
      </div>

      {/* KPI Bento Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-4 shadow-md">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Tracked Archive Events</span>
            <Database className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-100">
            {workspace?.cache_stats?.total_tracked ?? 0}
          </div>
          <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-400">
            <span className="text-rose-300">
              CRIT: {workspace?.cache_stats?.by_severity?.CRITICAL ?? 0}
            </span>
            <span>·</span>
            <span className="text-orange-300">
              HIGH: {workspace?.cache_stats?.by_severity?.HIGH ?? 0}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-4 shadow-md">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Latest Scan Queue ({latestDate || "None"})</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-100">
            {latestPayload?.counts?.total ?? 0}
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span className="text-emerald-300">Selected: {latestPayload?.counts?.selected ?? 0}</span>
            <span>·</span>
            <span className="text-amber-300">Pending: {latestPayload?.counts?.pending ?? 0}</span>
            <span>·</span>
            <span className="text-rose-300">Flagged: {latestPayload?.counts?.flagged ?? 0}</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-4 shadow-md">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Watchlists & Asset Inventory</span>
            <Activity className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-100">
            {(workspace?.counts?.inventory ?? 0) +
              (workspace?.counts?.telecom ?? 0) +
              (workspace?.counts?.vendor ?? 0)}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-400">
            App Inventory: {workspace?.counts?.inventory ?? 0} · Telecom: {workspace?.counts?.telecom ?? 0} · Vendor:{" "}
            {workspace?.counts?.vendor ?? 0}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-4 shadow-md">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Relevance Learning Model</span>
            <Brain className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-lg font-bold text-slate-100">
              {model?.trained ? "Trained" : "Collecting Labels"}
            </span>
            {model?.trained && model.cv_metrics?.balanced_accuracy !== undefined && (
              <span className="font-mono text-xs text-emerald-300">
                {(model.cv_metrics.balanced_accuracy * 100).toFixed(0)}% bal-acc
              </span>
            )}
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 text-[10px] text-slate-400">
            <div>
              <div className="flex justify-between">
                <span>Sel</span>
                <span className="font-mono">{model?.selected_count ?? 0}/{modelTarget}</span>
              </div>
              <div className="mt-0.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div className="h-full bg-emerald-500" style={{ width: `${selPct}%` }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between">
                <span>Rej</span>
                <span className="font-mono">{model?.rejected_count ?? 0}/{modelTarget}</span>
              </div>
              <div className="mt-0.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div className="h-full bg-rose-500" style={{ width: `${rejPct}%` }} />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Telemetry Charts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card
          title="Tracked Severity Distribution"
          subtitle="All deduplicated advisories recorded in SQLite / archive cache"
        >
          {severityChartData.every((d) => d.count === 0) ? (
            <EmptyState
              icon={Database}
              title="No Historical Cache Entries"
              description="Execute a Daily Scan to populate severity metrics."
            />
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={{ stroke: "#334155" }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={false} />
                  <Tooltip
                    cursor={{ fill: "rgba(30, 41, 59, 0.45)" }}
                    contentStyle={{
                      backgroundColor: "#0B111B",
                      borderColor: "#334155",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#F1F5F9",
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={46}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || "#64748B"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>

        <Card
          title={`Latest Daily Stream Mix (${latestDate || "No Scan"})`}
          subtitle="Exclusive classification routing across Telecom, Vendor, Miscellaneous, and Informational"
          action={
            latestDate ? (
              <Button size="xs" variant="ghost" onClick={() => onNavigate("reports")}>
                <FileBarChart2 className="h-3.5 w-3.5" /> View Outputs
              </Button>
            ) : undefined
          }
        >
          {loading ? (
            <SkeletonBlock className="h-56 w-full" />
          ) : streamChartData.every((d) => d.count === 0) ? (
            <EmptyState
              icon={FileBarChart2}
              title="No Daily Scan Stream Data"
              description="Run a 24-hour scan or ingest a manual advisory to inspect stream routing."
            />
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={streamChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={{ stroke: "#334155" }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94A3B8", fontSize: 11 }} axisLine={false} />
                  <Tooltip
                    cursor={{ fill: "rgba(30, 41, 59, 0.45)" }}
                    contentStyle={{
                      backgroundColor: "#0B111B",
                      borderColor: "#334155",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#F1F5F9",
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={46}>
                    {streamChartData.map((entry) => (
                      <Cell key={entry.name} fill={STREAM_COLORS[entry.name] || "#38BDF8"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>
      </div>

      {/* Bottom Split: Integration Posture + High-Priority Review Queue */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card
          title="Integration & Enrichment Posture"
          subtitle="Live credential presence & fallback state"
          action={
            <Button size="xs" variant="secondary" onClick={() => onNavigate("settings")}>
              <SlidersHorizontal className="h-3 w-3" /> Configure
            </Button>
          }
        >
          <div className="space-y-2.5 text-xs">
            {[
              {
                name: "Inoreader Collector",
                ok: Boolean(workspace?.providers.inoreader.configured),
                detail: workspace?.providers.inoreader.configured ? "Credentials active" : "Keys not configured",
              },
              {
                name: "Gemini AI Evaluator",
                ok: workspace?.providers.gemini.mode === "gemini",
                detail:
                  workspace?.providers.gemini.mode === "gemini"
                    ? `Active (${workspace.providers.gemini.model})`
                    : "Deterministic rule fallback",
              },
              {
                name: "NVD API 2.0",
                ok: Boolean(workspace?.providers.nvd.configured),
                detail: `Pacing ${workspace?.providers.nvd.pacing_seconds ?? 6.5}s/req`,
              },
              {
                name: "Tenable CVE Enrichment",
                ok: Boolean(workspace?.providers.tenable.configured),
                detail: workspace?.providers.tenable.configured ? "API keys stored" : "Optional (not configured)",
              },
              {
                name: "OpenAI Optional Fallback",
                ok: Boolean(workspace?.providers.openai.enabled && workspace?.providers.openai.configured),
                detail: workspace?.providers.openai.enabled ? "Enabled" : "Disabled",
              },
            ].map((row) => (
              <div
                key={row.name}
                className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#0B111B]/70 px-3 py-2"
              >
                <div>
                  <div className="font-medium text-slate-200">{row.name}</div>
                  <div className="text-[11px] text-slate-400">{row.detail}</div>
                </div>
                {row.ok ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                )}
              </div>
            ))}
          </div>
        </Card>

        <Card
          className="lg:col-span-2"
          title="Priority & Flagged Queue Snapshot"
          subtitle={latestDate ? `Critical/High/Flagged items from ${latestDate}` : "No daily review file loaded"}
          action={
            <Button size="xs" variant="primary" onClick={() => onNavigate("review")}>
              Open Workbench <ArrowRight className="h-3 w-3" />
            </Button>
          }
        >
          {loading ? (
            <div className="space-y-2">
              <SkeletonBlock className="h-12 w-full" />
              <SkeletonBlock className="h-12 w-full" />
              <SkeletonBlock className="h-12 w-full" />
            </div>
          ) : attentionRecords.length === 0 ? (
            <EmptyState
              icon={CheckCircle2}
              title="No High-Severity or Flagged Advisories Pending"
              description={
                latestDate
                  ? `All scanned advisories for ${latestDate} are clear or triaged.`
                  : "Run a Daily Scan or Manual Intake to review new security advisories."
              }
            />
          ) : (
            <div className="divide-y divide-slate-800/80 rounded-lg border border-slate-800/80 bg-[#0B111B]/50">
              {attentionRecords.map((rec) => (
                <button
                  key={rec.advisory_id || rec.article_id}
                  onClick={() => onNavigate("review")}
                  className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition hover:bg-[#162032]/70"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={rec.severity} />
                      <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium uppercase text-slate-300">
                        {rec.category}
                      </span>
                      {rec.cve_details && (
                        <span className="truncate font-mono text-[10px] text-cyan-300">{rec.cve_details}</span>
                      )}
                    </div>
                    <div className="mt-1 truncate text-xs font-medium text-slate-200">{rec.advisory_heading}</div>
                  </div>
                  <Badge
                    label={rec.review_decision}
                    tone={
                      rec.review_decision === "Selected"
                        ? "ok"
                        : rec.review_decision === "Rejected"
                        ? "danger"
                        : "warn"
                    }
                  />
                </button>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
