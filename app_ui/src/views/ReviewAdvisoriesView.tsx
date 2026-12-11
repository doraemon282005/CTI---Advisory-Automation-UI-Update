import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  FolderOpen,
  GitMerge,
  Loader2,
  Save,
  Search,
  Sparkles,
} from "lucide-react";
import { api } from "../api";
import { AdvisoryDetailDrawer } from "../components/AdvisoryDetailDrawer";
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

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: "bg-red-700 text-white",
  HIGH: "bg-orange-200 text-orange-950",
  MEDIUM: "bg-amber-200 text-amber-900",
  LOW: "bg-emerald-100 text-emerald-800",
  UNASSESSED: "bg-slate-200 text-slate-700",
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

export const ReviewAdvisoriesView: React.FC<Props> = ({ job, onGenerateAdvisories, onDataChanged }) => {
  const [dates, setDates] = useState<string[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [payload, setPayload] = useState<DailyAdvisoriesPayload | null>(null);
  const [reports, setReports] = useState<ReportsForDatePayload | null>(null);
  const [activeCategory, setActiveCategory] = useState<CategoryKey>("telecom");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [decisionFilter, setDecisionFilter] = useState<string>("ALL");
  const [flaggedOnly, setFlaggedOnly] = useState<boolean>(false);
  const [dupsOnly, setDupsOnly] = useState<boolean>(false);
  const [search, setSearch] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [patches, setPatches] = useState<Record<string, PendingPatch>>({});
  const [drawerKey, setDrawerKey] = useState<string | null>(null);
  const [generatedAfterRun, setGeneratedAfterRun] = useState<boolean>(false);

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
    return mergedRecords.filter((r) => {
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
  }, [mergedRecords, activeCategory, severityFilter, decisionFilter, flaggedOnly, dupsOnly, search]);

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
    <div className="mx-auto max-w-[1440px] space-y-4 px-5 pb-28 pt-5">
      {/* Top Bar: Date Selector & Category Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Scan Date
            </label>
            <select
              value={selectedDate}
              onChange={(e) => setSelectedDate(e.target.value)}
              className="mt-0.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-navy-900"
            >
              {dates.length === 0 && <option value="">No scan dates yet</option>}
              {dates.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap gap-1.5 pt-3 sm:pt-0">
            {CATEGORIES.map((cat) => (
              <button
                key={cat.key}
                onClick={() => setActiveCategory(cat.key)}
                className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
                  activeCategory === cat.key
                    ? "bg-navy-800 text-white shadow-sm"
                    : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                }`}
              >
                {cat.label}
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[10px] ${
                    activeCategory === cat.key ? "bg-white/20 text-white" : "bg-white text-slate-700"
                  }`}
                >
                  {categoryCounts[cat.key]}
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Bulk Actions */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => applyBulkDecision("Selected")}
            disabled={visibleRecords.length === 0}
            className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-40"
          >
            Select All Visible
          </button>
          <button
            onClick={() => applyBulkDecision("Rejected")}
            disabled={visibleRecords.length === 0}
            className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-800 hover:bg-rose-100 disabled:opacity-40"
          >
            Reject All Visible
          </button>
          <button
            onClick={handleSaveChanges}
            disabled={dirtyCount === 0 || saving}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-40"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : `Save Changes${dirtyCount ? ` (${dirtyCount})` : ""}`}
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs shadow-sm">
        <div className="relative min-w-[240px] flex-1">
          <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search heading, matched application, CVEs, or source..."
            className="w-full rounded-lg border border-slate-300 py-1.5 pl-8 pr-3 text-xs focus:border-navy-700 focus:outline-none"
          />
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium"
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
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium"
        >
          <option value="ALL">All Decisions</option>
          <option value="Selected">Selected</option>
          <option value="Pending">Pending</option>
          <option value="Rejected">Rejected</option>
          <option value="Previously Reported">Previously Reported</option>
        </select>

        <label className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700">
          <input
            type="checkbox"
            checked={flaggedOnly}
            onChange={(e) => setFlaggedOnly(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-300"
          />
          Flagged / Needs Attention
        </label>

        <label className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700">
          <input
            type="checkbox"
            checked={dupsOnly}
            onChange={(e) => setDupsOnly(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-300"
          />
          Duplicate Candidates
        </label>
      </div>

      {notice && (
        <div
          className={`rounded-xl border px-4 py-2.5 text-xs font-medium ${
            notice.type === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {notice.text}
        </div>
      )}

      {/* Review Table */}
      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-navy-800 text-[11px] font-semibold uppercase tracking-wide text-white">
                <th className="px-3 py-3">Severity</th>
                <th className="px-3 py-3">CVSS</th>
                <th className="px-3 py-3">Type</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Advisory Heading</th>
                <th className="px-3 py-3">Matched App</th>
                <th className="px-3 py-3">CVEs</th>
                <th className="px-3 py-3">Model Suggestion</th>
                <th className="px-3 py-3">Duplicate Check</th>
                <th className="px-3 py-3 text-center">Review Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={10} className="px-4 py-12 text-center text-slate-500">
                    <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-navy-800" />
                    Loading advisories...
                  </td>
                </tr>
              ) : visibleRecords.length === 0 ? (
                <tr>
                  <td colSpan={10} className="px-4 py-12 text-center text-slate-500">
                    {dates.length === 0
                      ? "No daily scans found yet. Run a Daily Scan first."
                      : "No advisories match the current category and filter criteria."}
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
                      className={`transition hover:bg-slate-50 ${isDirty ? "bg-sky-50/40" : ""}`}
                    >
                      <td className="whitespace-nowrap px-3 py-3">
                        <span
                          className={`inline-block rounded px-2 py-0.5 text-[10px] font-bold ${
                            SEVERITY_BADGE[r.severity] || SEVERITY_BADGE.UNASSESSED
                          }`}
                        >
                          {r.severity}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-700">
                        {r.cvss_score || "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-medium text-slate-700">{r.advisory_type}</td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                            r.delivery_status === "UPDATE"
                              ? "bg-amber-100 text-amber-800"
                              : r.delivery_status === "NO CHANGE"
                              ? "bg-slate-100 text-slate-600"
                              : "bg-sky-100 text-sky-800"
                          }`}
                        >
                          {r.delivery_status || "NEW"}
                        </span>
                      </td>
                      <td className="max-w-[340px] px-3 py-3">
                        <button
                          onClick={() => setDrawerKey(key)}
                          className="text-left font-semibold text-navy-900 hover:text-navy-700 hover:underline"
                        >
                          {r.advisory_heading}
                        </button>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                          <span>{r.source_name}</span>
                          {r.detailed_report_exists && (
                            <span className="inline-flex items-center gap-0.5 text-emerald-700">
                              <FileText className="h-3 w-3" /> .docx ready
                            </span>
                          )}
                          {r.published_by && (
                            <span className="inline-flex items-center gap-0.5 text-sky-700" title={r.published_at || ""}>
                              Published by {r.published_by}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="max-w-[180px] truncate px-3 py-3 text-slate-700" title={r.matched_app}>
                        {r.matched_app || "—"}
                      </td>
                      <td className="max-w-[160px] truncate px-3 py-3 font-mono text-[11px] text-slate-700" title={r.cve_details}>
                        {r.cve_details || "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-slate-600">
                        {r.model_suggestion ? (
                          <span>
                            {r.model_suggestion}
                            {r.relevance_score !== null ? ` (${r.relevance_score.toFixed(2)})` : ""}
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        {r.duplicate_check ? (
                          <button
                            onClick={() => setDrawerKey(key)}
                            className="inline-flex items-center gap-1 rounded bg-navy-800/10 px-2 py-0.5 text-[11px] font-semibold text-navy-900"
                          >
                            <GitMerge className="h-3 w-3" /> {r.duplicate_check}
                          </button>
                        ) : hasDupAlert ? (
                          <button
                            onClick={() => setDrawerKey(key)}
                            className="inline-flex items-center gap-1 rounded bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-900 hover:bg-amber-200"
                          >
                            <AlertTriangle className="h-3 w-3" /> Inspect
                          </button>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <div className="flex justify-center gap-1">
                          {(["Selected", "Rejected", "Pending"] as const).map((dec) => {
                            const active = r.review_decision === dec;
                            const style =
                              dec === "Selected"
                                ? active
                                  ? "bg-emerald-600 text-white border-emerald-600"
                                  : "bg-white text-emerald-700 border-emerald-200 hover:bg-emerald-50"
                                : dec === "Rejected"
                                ? active
                                  ? "bg-rose-600 text-white border-rose-600"
                                  : "bg-white text-rose-700 border-rose-200 hover:bg-rose-50"
                                : active
                                ? "bg-slate-700 text-white border-slate-700"
                                : "bg-white text-slate-600 border-slate-300 hover:bg-slate-100";
                            return (
                              <button
                                key={dec}
                                onClick={() => applyPatch(key, { review_decision: dec })}
                                className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${style}`}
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
      <div className="fixed bottom-0 left-0 right-0 z-20 border-t border-slate-200 bg-white/95 px-5 py-3 shadow-lg backdrop-blur">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600">
            <span>
              Total: <strong className="text-slate-900">{mergedRecords.length}</strong>
            </span>
            <span>
              Selected: <strong className="text-emerald-700">{mergedRecords.filter((r) => r.review_decision === "Selected").length}</strong>
            </span>
            <span>
              Report Queue (Selected non-LOW):{" "}
              <strong className="text-navy-900">{selectedNonLowCount}</strong>
            </span>
            {runningProcess && (
              <span className="inline-flex items-center gap-1.5 font-semibold text-navy-800">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                {job.message} ({job.percent}%)
              </span>
            )}
            {generatedAfterRun && !runningProcess && (
              <span className="inline-flex items-center gap-1 font-semibold text-emerald-700">
                <CheckCircle2 className="h-4 w-4" /> Reports & Master archives updated
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(reports?.word_reports?.length || 0) > 0 && (
              <button
                onClick={() => api.openPath(reports!.word_reports[0].path)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                title={reports!.word_reports[0].name}
              >
                <FileText className="h-3.5 w-3.5 text-sky-700" /> Open .docx ({reports!.word_reports.length})
              </button>
            )}
            {(reports?.daily_workbooks?.length || 0) > 0 && (
              <button
                onClick={() => {
                  const preferred =
                    reports!.daily_workbooks.find((w) => w.category === activeCategory) ||
                    reports!.daily_workbooks[0];
                  api.openPath(preferred.path);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-700" /> Open .xlsx
              </button>
            )}
            {reports?.day_dir && (
              <button
                onClick={() => api.openPath(reports.day_dir)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <FolderOpen className="h-3.5 w-3.5 text-amber-600" /> Open Reports Folder
              </button>
            )}
            <button
              onClick={handleGenerate}
              disabled={!selectedDate || runningProcess || job.status === "running"}
              className="inline-flex items-center gap-2 rounded-xl bg-navy-800 px-5 py-2.5 text-xs font-bold text-white shadow-sm hover:bg-navy-700 disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" />
              Generate Advisories ({selectedNonLowCount} queued)
            </button>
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
