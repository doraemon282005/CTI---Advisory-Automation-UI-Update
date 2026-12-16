import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  FolderOpen,
  GitMerge,
  Loader2,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { api } from "../api";
import { AdvisoryDetailDrawer } from "../components/AdvisoryDetailDrawer";
import { Badge, Button, EmptyState, SeverityBadge, cn } from "../components/ui";
import type {
  AdvisoryRecord,
  CategoryKey,
  DailyAdvisoriesPayload,
  DuplicateCheckValue,
  JobState,
  ReportsForDatePayload,
  ReviewDecision,
} from "../types";

interface Props {
  job: JobState;
  onGenerateAdvisories: (targetDate: string) => Promise<void>;
  onDataChanged: () => void;
}

const CATEGORIES: { key: CategoryKey; label: string }[] = [
  { key: "telecom", label: "Telecom" },
  { key: "vendor", label: "Vendor" },
  { key: "miscellaneous", label: "Miscellaneous" },
  { key: "informational", label: "Informational" },
];

const SEV_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNASSESSED: 0,
};

type PendingPatch = {
  advisory_id?: string;
  article_id?: string;
  version?: number;
  review_decision?: ReviewDecision;
  duplicate_check?: DuplicateCheckValue;
  advisory_type?: string;
  severity?: string;
  advisory_heading?: string;
  recommendation?: string;
  impact_summary?: string;
};

type SortKey = "default" | "severity" | "cvss" | "heading";

export const ReviewAdvisoriesView: React.FC<Props> = ({ job, onGenerateAdvisories, onDataChanged }) => {
  const [dates, setDates] = useState<string[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [payload, setPayload] = useState<DailyAdvisoriesPayload | null>(null);
  const [reports, setReports] = useState<ReportsForDatePayload | null>(null);
  const [activeCategory, setActiveCategory] = useState<CategoryKey>("telecom");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [decisionFilter, setDecisionFilter] = useState<string>("ALL");
  const [sortBy, setSortBy] = useState<SortKey>("default");
  const [flaggedOnly, setFlaggedOnly] = useState<boolean>(false);
  const [dupsOnly, setDupsOnly] = useState<boolean>(false);
  const [search, setSearch] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [patches, setPatches] = useState<Record<string, PendingPatch>>({});
  const [drawerKey, setDrawerKey] = useState<string | null>(null);
  const [generatedAfterRun, setGeneratedAfterRun] = useState<boolean>(false);
  const [remoteUpdateNotice, setRemoteUpdateNotice] = useState<string | null>(null);

  const loadDatesAndLatest = useCallback(async () => {
    try {
      const res = await api.getAdvisoryDates();
      setDates(res.dates);
      if (res.dates.length > 0 && (!selectedDate || !res.dates.includes(selectedDate))) {
        setSelectedDate(res.dates[0]);
      }
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Failed to load scan dates" });
    }
  }, [selectedDate]);

  const loadDateData = useCallback(async (dateStr: string) => {
    if (!dateStr) return;
    setLoading(true);
    setNotice(null);
    setRemoteUpdateNotice(null);
    try {
      const [advRes, repRes] = await Promise.all([api.getAdvisories(dateStr), api.getReports(dateStr)]);
      setPayload(advRes);
      setReports(repRes);
      setPatches({});
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Failed to load daily advisories" });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDatesAndLatest();
  }, [loadDatesAndLatest]);

  useEffect(() => {
    if (selectedDate) {
      loadDateData(selectedDate);
    }
  }, [selectedDate, loadDateData]);

  // Multi-user live synchronization poll
  useEffect(() => {
    if (!selectedDate) return;
    let active = true;
    const timer = window.setInterval(async () => {
      if (!active || saving || loading) return;
      try {
        const [advRes, repRes] = await Promise.all([api.getAdvisories(selectedDate), api.getReports(selectedDate)]);
        if (!active) return;
        const dirtyKeys = Object.keys(patches);
        if (dirtyKeys.length === 0) {
          setPayload(advRes);
          setReports(repRes);
          setRemoteUpdateNotice(null);
        } else {
          const serverMap = new Map<string, AdvisoryRecord>();
          for (const rec of advRes.records) {
            serverMap.set(rec.advisory_id || rec.article_id, rec);
          }
          const conflicted = dirtyKeys.some((k) => {
            const p = patches[k];
            const srv = serverMap.get(k);
            return srv && p?.version !== undefined && srv.version !== undefined && srv.version !== p.version;
          });
          if (conflicted) {
            setRemoteUpdateNotice(
              "Another analyst saved newer revisions to rows you are editing. Click Reload Latest before saving."
            );
          }
        }
      } catch {
        // ignore transient poll error
      }
    }, 10000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [selectedDate, saving, loading, patches]);

  // Reload automatically when a run_daily or process_reviewed job finishes
  useEffect(() => {
    if (job.status === "completed") {
      if (job.job_type === "process_reviewed") {
        setGeneratedAfterRun(true);
      }
      loadDatesAndLatest().then(() => {
        if (selectedDate) loadDateData(selectedDate);
      });
    }
  }, [job.status, job.job_type, selectedDate, loadDatesAndLatest, loadDateData]);

  const mergedRecords: AdvisoryRecord[] = useMemo(() => {
    const raw = payload?.records || [];
    return raw.map((r) => {
      const key = r.advisory_id || r.article_id;
      const p = patches[key];
      return p ? { ...r, ...p } : r;
    });
  }, [payload, patches]);

  const categoryCounts = useMemo(() => {
    const map: Record<CategoryKey, number> = {
      telecom: 0,
      vendor: 0,
      miscellaneous: 0,
      informational: 0,
    };
    for (const r of mergedRecords) {
      if (r.category in map) map[r.category] += 1;
    }
    return map;
  }, [mergedRecords]);

  const visibleRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = mergedRecords.filter((r) => {
      if (r.category !== activeCategory) return false;
      if (severityFilter !== "ALL" && r.severity !== severityFilter) return false;
      if (decisionFilter !== "ALL" && r.review_decision !== decisionFilter) return false;
      if (
        flaggedOnly &&
        !(r.initial_triage === "Flagged" || r.duplicate_note || r.duplicate_candidate_ids.length > 0)
      ) {
        return false;
      }
      if (dupsOnly && !(r.duplicate_candidate_ids.length > 0 || r.duplicate_note || r.source_references.length > 1)) {
        return false;
      }
      if (q) {
        const hay = `${r.advisory_heading} ${r.matched_app} ${r.cve_details} ${r.source_name}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if (sortBy === "default") return filtered;
    const copy = [...filtered];
    if (sortBy === "severity") {
      copy.sort((a, b) => (SEV_RANK[b.severity] ?? -1) - (SEV_RANK[a.severity] ?? -1));
    } else if (sortBy === "cvss") {
      const num = (v: string) => parseFloat(String(v || "").replace(/[^\d.]/g, "")) || 0;
      copy.sort((a, b) => num(b.cvss_score) - num(a.cvss_score));
    } else if (sortBy === "heading") {
      copy.sort((a, b) => (a.advisory_heading || "").localeCompare(b.advisory_heading || ""));
    }
    return copy;
  }, [mergedRecords, activeCategory, severityFilter, decisionFilter, flaggedOnly, dupsOnly, search, sortBy]);

  const selectedNonLowCount = useMemo(
    () => mergedRecords.filter((r) => r.review_decision === "Selected" && r.severity !== "LOW").length,
    [mergedRecords]
  );

  const dirtyCount = Object.keys(patches).length;

  const applyPatch = (key: string, patch: Omit<PendingPatch, "advisory_id" | "article_id">) => {
    const target = mergedRecords.find((r) => (r.advisory_id || r.article_id) === key);
    if (!target) return;
    setPatches((prev) => ({
      ...prev,
      [key]: {
        ...(prev[key] || {}),
        advisory_id: target.advisory_id,
        article_id: target.article_id,
        version: prev[key]?.version ?? target.version,
        ...patch,
      },
    }));
  };

  const applyBulkDecision = (decision: ReviewDecision) => {
    const next: Record<string, PendingPatch> = { ...patches };
    for (const r of visibleRecords) {
      const key = r.advisory_id || r.article_id;
      next[key] = {
        ...(next[key] || {}),
        advisory_id: r.advisory_id,
        article_id: r.article_id,
        version: next[key]?.version ?? r.version,
        review_decision: decision,
      };
    }
    setPatches(next);
  };

  const handleSaveChanges = async (): Promise<boolean> => {
    if (!selectedDate || dirtyCount === 0) return true;
    setSaving(true);
    setNotice(null);
    try {
      const res = await api.patchAdvisories(selectedDate, Object.values(patches));
      setPayload(res.data);
      setPatches({});
      const warns = res.save_result.save_warnings;
      setNotice({
        type: "ok",
        text:
          warns.length > 0
            ? `Saved ${res.save_result.updated} update(s) with warning: ${warns.join("; ")}`
            : `Saved ${res.save_result.updated} review update(s) to daily workbooks.`,
      });
      onDataChanged();
      return true;
    } catch (e: any) {
      if (e?.status === 409) {
        await loadDateData(selectedDate);
        setNotice({
          type: "err",
          text: `${e?.message || "Version conflict: another analyst updated this advisory."} Reloaded latest server state — review and re-apply if needed.`,
        });
      } else {
        setNotice({ type: "err", text: e?.message || "Failed to save changes" });
      }
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleGenerate = async () => {
    if (!selectedDate) return;
    setGeneratedAfterRun(false);
    const saved = await handleSaveChanges();
    if (!saved) return;
    try {
      await onGenerateAdvisories(selectedDate);
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Failed to start report generation" });
    }
  };

  const activeDrawerRecord = useMemo(
    () => mergedRecords.find((r) => (r.advisory_id || r.article_id) === drawerKey) || null,
    [mergedRecords, drawerKey]
  );

  const runningProcess = job.status === "running" && job.job_type === "process_reviewed";

  return (
    <div className="mx-auto max-w-[1440px] space-y-4 px-4 pb-28 pt-5 lg:px-6">
      {/* Top Bar: Date Selector, Category Stream Tabs, Bulk Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-[#111927] p-4 shadow-lg">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-400">Scan Date</label>
            <select
              value={selectedDate}
              onChange={(e) => setSelectedDate(e.target.value)}
              className="mt-0.5 rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs font-semibold text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              {dates.length === 0 && <option value="">No scan dates yet</option>}
              {dates.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap gap-1.5 pt-2 sm:pt-0">
            {CATEGORIES.map((cat) => (
              <button
                key={cat.key}
                onClick={() => setActiveCategory(cat.key)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition",
                  activeCategory === cat.key
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-800 bg-[#0B111B] text-slate-400 hover:border-slate-700 hover:text-slate-200"
                )}
              >
                {cat.label}
                <span
                  className={cn(
                    "rounded px-1.5 py-0.5 font-mono text-[10px]",
                    activeCategory === cat.key ? "bg-cyan-500/20 text-cyan-100" : "bg-slate-800 text-slate-300"
                  )}
                >
                  {categoryCounts[cat.key]}
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Bulk Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="xs"
            variant="secondary"
            onClick={() => selectedDate && loadDateData(selectedDate)}
            disabled={!selectedDate || loading || saving}
            title="Reload latest server revisions from shared database"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
            Refresh
          </Button>
          <Button
            size="xs"
            variant="secondary"
            onClick={() => applyBulkDecision("Selected")}
            disabled={visibleRecords.length === 0}
            className="border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/10"
          >
            Select All Visible
          </Button>
          <Button
            size="xs"
            variant="secondary"
            onClick={() => applyBulkDecision("Rejected")}
            disabled={visibleRecords.length === 0}
            className="border-rose-500/35 text-rose-300 hover:bg-rose-500/10"
          >
            Reject All Visible
          </Button>
          <Button
            size="sm"
            variant={dirtyCount > 0 ? "primary" : "secondary"}
            onClick={handleSaveChanges}
            disabled={dirtyCount === 0 || saving}
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : `Save Changes${dirtyCount ? ` (${dirtyCount})` : ""}`}
          </Button>
        </div>
      </div>

      {/* Filters & Sort */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-slate-800/90 bg-[#111927] px-4 py-3 text-xs">
        <div className="relative min-w-[240px] flex-1">
          <Search className="absolute left-3 top-2 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search heading, matched application, CVEs, or source..."
            className="w-full rounded-lg border border-slate-700 bg-[#0B111B] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0B111B] px-2.5 py-1.5 font-medium text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="UNASSESSED">UNASSESSED</option>
        </select>

        <select
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0B111B] px-2.5 py-1.5 font-medium text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="ALL">All Decisions</option>
          <option value="Selected">Selected</option>
          <option value="Pending">Pending</option>
          <option value="Rejected">Rejected</option>
          <option value="Previously Reported">Previously Reported</option>
        </select>

        <div className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#0B111B] px-2.5 py-1.5 text-slate-200">
          <ArrowUpDown className="h-3.5 w-3.5 text-slate-400" />
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as SortKey)}
            className="bg-transparent font-medium text-slate-200 focus:outline-none"
          >
            <option value="default" className="bg-[#111927]">
              Sort: Default
            </option>
            <option value="severity" className="bg-[#111927]">
              Sort: Severity
            </option>
            <option value="cvss" className="bg-[#111927]">
              Sort: CVSS
            </option>
            <option value="heading" className="bg-[#111927]">
              Sort: Heading
            </option>
          </select>
        </div>

        <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0B111B] px-2.5 py-1.5 font-medium text-slate-300 hover:border-slate-700">
          <input
            type="checkbox"
            checked={flaggedOnly}
            onChange={(e) => setFlaggedOnly(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-amber-500"
          />
          Flagged Only
        </label>

        <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0B111B] px-2.5 py-1.5 font-medium text-slate-300 hover:border-slate-700">
          <input
            type="checkbox"
            checked={dupsOnly}
            onChange={(e) => setDupsOnly(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-cyan-500"
          />
          Duplicates Only
        </label>
      </div>

      {notice && (
        <div
          className={cn(
            "rounded-xl border px-4 py-2.5 text-xs font-medium",
            notice.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          )}
        >
          {notice.text}
        </div>
      )}

      {remoteUpdateNotice && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-medium text-amber-200">
          <span>{remoteUpdateNotice}</span>
          <Button size="xs" variant="warn" onClick={() => selectedDate && loadDateData(selectedDate)}>
            Reload Latest
          </Button>
        </div>
      )}

      {/* Advisory Data Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800/90 bg-[#111927] shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0D1422] text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <th className="px-3 py-3">Severity</th>
                <th className="px-3 py-3">CVSS</th>
                <th className="px-3 py-3">Type</th>
                <th className="px-3 py-3">State</th>
                <th className="px-3 py-3">Advisory Heading</th>
                <th className="px-3 py-3">Matched App</th>
                <th className="px-3 py-3">CVEs</th>
                <th className="px-3 py-3">Model Hint</th>
                <th className="px-3 py-3">Dedup</th>
                <th className="px-3 py-3 text-center">Review Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={10} className="px-4 py-14 text-center text-slate-400">
                    <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-cyan-400" />
                    Loading advisories...
                  </td>
                </tr>
              ) : visibleRecords.length === 0 ? (
                <tr>
                  <td colSpan={10} className="p-6">
                    <EmptyState
                      icon={ShieldAlert}
                      title={dates.length === 0 ? "No Daily Scans Recorded" : "No Matching Advisories"}
                      description={
                        dates.length === 0
                          ? "Run a Daily Scan or Manual Intake first to stage reviewable advisories."
                          : "Try clearing search terms, severity/decision filters, or switching category streams."
                      }
                    />
                  </td>
                </tr>
              ) : (
                visibleRecords.map((r) => {
                  const key = r.advisory_id || r.article_id;
                  const isDirty = Boolean(patches[key]);
                  const hasDupAlert =
                    r.duplicate_candidate_ids.length > 0 || Boolean(r.duplicate_note) || r.initial_triage === "Flagged";
                  return (
                    <tr
                      key={key}
                      className={cn(
                        "transition-colors hover:bg-[#162032]/75",
                        isDirty && "bg-cyan-500/5"
                      )}
                    >
                      <td className="whitespace-nowrap px-3 py-3">
                        <SeverityBadge severity={r.severity} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-300 tabular-nums">
                        {r.cvss_score || "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-medium text-slate-300">{r.advisory_type}</td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <Badge
                          label={r.delivery_status || "NEW"}
                          tone={
                            r.delivery_status === "UPDATE"
                              ? "warn"
                              : r.delivery_status === "NO CHANGE"
                              ? "neutral"
                              : "info"
                          }
                        />
                      </td>
                      <td className="max-w-[360px] px-3 py-3">
                        <button
                          onClick={() => setDrawerKey(key)}
                          className="text-left font-semibold text-slate-100 transition hover:text-cyan-300 hover:underline"
                        >
                          {r.advisory_heading}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                          <span>{r.source_name}</span>
                          {r.detailed_report_exists && (
                            <span className="inline-flex items-center gap-0.5 text-emerald-400">
                              <FileText className="h-3 w-3" /> .docx
                            </span>
                          )}
                          {r.published_by && (
                            <span className="inline-flex items-center gap-0.5 text-sky-300" title={r.published_at || ""}>
                              Published ({r.published_by})
                            </span>
                          )}
                          <span
                            className="font-mono text-[10px] text-slate-500"
                            title={r.updated_by ? `Updated by ${r.updated_by} at ${r.updated_at || ""}` : ""}
                          >
                            v{r.version || 1}
                            {r.updated_by ? ` · ${r.updated_by}` : ""}
                          </span>
                        </div>
                      </td>
                      <td className="max-w-[180px] truncate px-3 py-3 text-slate-300" title={r.matched_app}>
                        {r.matched_app || "—"}
                      </td>
                      <td
                        className="max-w-[160px] truncate px-3 py-3 font-mono text-[11px] text-cyan-300"
                        title={r.cve_details}
                      >
                        {r.cve_details || "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-slate-400">
                        {r.model_suggestion ? (
                          <span className="font-mono text-[11px] text-indigo-300">
                            {r.model_suggestion}
                            {r.relevance_score !== null ? ` (${r.relevance_score.toFixed(2)})` : ""}
                          </span>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        {r.duplicate_check ? (
                          <button
                            onClick={() => setDrawerKey(key)}
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/15 px-2 py-0.5 text-[11px] font-medium text-cyan-200"
                          >
                            <GitMerge className="h-3 w-3" /> {r.duplicate_check}
                          </button>
                        ) : hasDupAlert ? (
                          <button
                            onClick={() => setDrawerKey(key)}
                            className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-200 hover:bg-amber-500/25"
                          >
                            <AlertTriangle className="h-3 w-3" /> Inspect
                          </button>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <div className="flex justify-center gap-1">
                          {(["Selected", "Rejected", "Pending"] as const).map((dec) => {
                            const active = r.review_decision === dec;
                            const style =
                              dec === "Selected"
                                ? active
                                  ? "border-emerald-500 bg-emerald-600 text-white"
                                  : "border-emerald-500/30 bg-[#0B111B] text-emerald-300 hover:bg-emerald-500/10"
                                : dec === "Rejected"
                                ? active
                                  ? "border-rose-500 bg-rose-600 text-white"
                                  : "border-rose-500/30 bg-[#0B111B] text-rose-300 hover:bg-rose-500/10"
                                : active
                                ? "border-slate-500 bg-slate-600 text-white"
                                : "border-slate-700 bg-[#0B111B] text-slate-400 hover:bg-slate-800";
                            return (
                              <button
                                key={dec}
                                onClick={() => applyPatch(key, { review_decision: dec })}
                                className={`rounded border px-2 py-0.5 text-[11px] font-semibold transition ${style}`}
                              >
                                {dec}
                              </button>
                            );
                          })}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Sticky Bottom Action Bar */}
      <div className="fixed bottom-0 left-0 right-0 z-20 border-t border-slate-800 bg-[#0B111B]/95 px-5 py-3 shadow-2xl backdrop-blur-md lg:pl-20">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
            <span>
              Total: <strong className="font-mono text-slate-100">{mergedRecords.length}</strong>
            </span>
            <span>
              Selected:{" "}
              <strong className="font-mono text-emerald-300">
                {mergedRecords.filter((r) => r.review_decision === "Selected").length}
              </strong>
            </span>
            <span>
              Publish Queue (Selected non-LOW):{" "}
              <strong className="font-mono text-cyan-300">{selectedNonLowCount}</strong>
            </span>
            {runningProcess && (
              <span className="inline-flex items-center gap-1.5 font-semibold text-cyan-300">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                {job.message} ({job.percent}%)
              </span>
            )}
            {generatedAfterRun && !runningProcess && (
              <span className="inline-flex items-center gap-1 font-semibold text-emerald-300">
                <CheckCircle2 className="h-4 w-4" /> Reports & Master archives updated
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(reports?.word_reports?.length || 0) > 0 && (
              <Button
                size="xs"
                variant="secondary"
                onClick={() => api.openPath(reports!.word_reports[0].path)}
                title={reports!.word_reports[0].name}
              >
                <FileText className="h-3.5 w-3.5 text-sky-400" /> Open .docx ({reports!.word_reports.length})
              </Button>
            )}
            {(reports?.daily_workbooks?.length || 0) > 0 && (
              <Button
                size="xs"
                variant="secondary"
                onClick={() => {
                  const preferred =
                    reports!.daily_workbooks.find((w) => w.category === activeCategory) ||
                    reports!.daily_workbooks[0];
                  api.openPath(preferred.path);
                }}
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-400" /> Open .xlsx
              </Button>
            )}
            {reports?.day_dir && (
              <Button size="xs" variant="secondary" onClick={() => api.openPath(reports.day_dir)}>
                <FolderOpen className="h-3.5 w-3.5 text-amber-400" /> Open Reports Folder
              </Button>
            )}
            <Button
              size="md"
              variant="primary"
              onClick={handleGenerate}
              disabled={!selectedDate || runningProcess || job.status === "running"}
            >
              <Sparkles className="h-4 w-4" />
              Generate Advisories ({selectedNonLowCount} queued)
            </Button>
          </div>
        </div>
      </div>

      {/* Slide-over Detail & Duplicate Drawer */}
      <AdvisoryDetailDrawer
        record={activeDrawerRecord}
        onClose={() => setDrawerKey(null)}
        onApprove={async (rec) => {
          if (!selectedDate) return;
          try {
            const res = await api.approveAdvisory(selectedDate, rec.advisory_id || rec.article_id, rec.version);
            setNotice({ type: "ok", text: `Approved ${res.record.advisory_heading}` });
            await loadDateData(selectedDate);
            onDataChanged();
          } catch (ex: any) {
            if (ex?.status === 409) {
              await loadDateData(selectedDate);
              setNotice({
                type: "err",
                text: `${ex?.message || "Another analyst updated this advisory."} Reloaded latest version.`,
              });
            } else {
              setNotice({ type: "err", text: ex?.message || "Approval failed" });
            }
          }
        }}
        onApplyPatch={applyPatch}
      />
    </div>
  );
};
