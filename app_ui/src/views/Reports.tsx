import React, { useCallback, useEffect, useState } from "react";
import { Download, ExternalLink, FileSpreadsheet, FileText, FolderOpen, RefreshCw, Sparkles } from "lucide-react";
import { api } from "../api";
import type { JobState, ReportsForDatePayload } from "../types";

interface Props {
  job: JobState;
  onGenerateAdvisories: (targetDate: string) => Promise<void>;
  onRefreshReports: () => Promise<void>;
}

function fmtSize(bytes: number): string {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ReportsView: React.FC<Props> = ({ job, onGenerateAdvisories, onRefreshReports }) => {
  const [dates, setDates] = useState<string[]>([]);
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [reports, setReports] = useState<ReportsForDatePayload | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const loadDates = useCallback(async () => {
    try {
      const res = await api.getAdvisoryDates();
      setDates(res.dates);
      if (res.dates.length > 0 && (!selectedDate || !res.dates.includes(selectedDate))) {
        setSelectedDate(res.dates[0]);
      }
    } catch (e: any) {
      setErr(e?.message || "Failed to load report dates");
    }
  }, [selectedDate]);

  const loadReports = useCallback(async (dateStr: string) => {
    if (!dateStr) return;
    setErr(null);
    try {
      const res = await api.getReports(dateStr);
      setReports(res);
    } catch (e: any) {
      setErr(e?.message || "Failed to load reports");
    }
  }, []);

  useEffect(() => {
    loadDates();
  }, [loadDates]);

  useEffect(() => {
    if (selectedDate) loadReports(selectedDate);
  }, [selectedDate, loadReports]);

  useEffect(() => {
    if (job.status === "completed" && selectedDate) {
      loadReports(selectedDate);
    }
  }, [job.status, selectedDate, loadReports]);

  const busy = job.status === "running";

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-5 py-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-lg font-bold text-navy-900">Generated Reports & Archives</h2>
          <p className="mt-1 text-xs text-slate-600">
            Daily Excel workbooks, Word (.docx) detailed advisories, PDF advisories, and Master archive workbooks.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedDate}
            onChange={(e) => setSelectedDate(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold"
          >
            {dates.length === 0 ? <option value="">No scan dates</option> : dates.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
          <button
            onClick={() => onRefreshReports()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh All
          </button>
          <button
            onClick={() => selectedDate && onGenerateAdvisories(selectedDate)}
            disabled={busy || !selectedDate}
            className="inline-flex items-center gap-1.5 rounded-lg bg-navy-800 px-4 py-2 text-xs font-semibold text-white hover:bg-navy-700 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" /> Generate Advisories & PDFs
          </button>
        </div>
      </div>

      {err && <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">{err}</div>}

      {reports && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-bold text-navy-900">Daily Workbooks ({reports.daily_workbooks.length})</h3>
              <button
                onClick={() => api.openPath(reports.day_dir)}
                className="inline-flex items-center gap-1 text-xs font-medium text-navy-700 hover:underline"
              >
                <FolderOpen className="h-3.5 w-3.5" /> Open Folder
              </button>
            </div>
            <div className="space-y-2">
              {reports.daily_workbooks.map((item) => (
                <div key={item.path} className="flex items-center justify-between rounded-lg border border-slate-100 px-3 py-2 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileSpreadsheet className="h-4 w-4 shrink-0 text-emerald-700" />
                    <span className="truncate font-medium text-slate-800">{item.name}</span>
                    {item.category === "published" && (
                      <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-800">
                        Published List
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-slate-400">{fmtSize(item.size_bytes)}</span>
                    <button onClick={() => api.openPath(item.path)} className="text-navy-700 hover:underline" title="Open">
                      <ExternalLink className="h-3.5 w-3.5" />
                    </button>
                    <a href={api.downloadReportUrl(item.path)} download={item.name} className="text-slate-600 hover:text-slate-900" title="Download">
                      <Download className="h-3.5 w-3.5" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="mb-3 text-sm font-bold text-navy-900">Master Archives ({reports.masters.length})</h3>
            <div className="space-y-2">
              {reports.masters.map((item) => (
                <div key={item.path} className="flex items-center justify-between rounded-lg border border-slate-100 px-3 py-2 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileSpreadsheet className="h-4 w-4 shrink-0 text-navy-700" />
                    <span className="truncate font-medium text-slate-800">{item.name}</span>
                    {item.category === "published" && (
                      <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-800">
                        Master Published
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-slate-400">{fmtSize(item.size_bytes)}</span>
                    <button onClick={() => api.openPath(item.path)} className="text-navy-700 hover:underline" title="Open">
                      <ExternalLink className="h-3.5 w-3.5" />
                    </button>
                    <a href={api.downloadReportUrl(item.path)} download={item.name} className="text-slate-600 hover:text-slate-900" title="Download">
                      <Download className="h-3.5 w-3.5" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-bold text-navy-900">Word Detailed Reports ({reports.word_reports.length})</h3>
              <button
                onClick={() => api.openPath(reports.word_dir)}
                className="inline-flex items-center gap-1 text-xs font-medium text-navy-700 hover:underline"
              >
                <FolderOpen className="h-3.5 w-3.5" /> Open Folder
              </button>
            </div>
            <div className="max-h-72 space-y-2 overflow-y-auto">
              {reports.word_reports.length === 0 ? (
                <div className="text-xs text-slate-400">No Word reports generated for this date yet.</div>
              ) : (
                reports.word_reports.map((item) => (
                  <div key={item.path} className="flex items-center justify-between rounded-lg border border-slate-100 px-3 py-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <FileText className="h-4 w-4 shrink-0 text-sky-700" />
                      <span className="truncate font-medium text-slate-800">{item.name}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-slate-400">{fmtSize(item.size_bytes)}</span>
                      <button onClick={() => api.openPath(item.path)} className="text-navy-700 hover:underline">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a href={api.downloadReportUrl(item.path)} download={item.name} className="text-slate-600 hover:text-slate-900">
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-bold text-navy-900">PDF Advisory Reports ({reports.pdf_reports?.length || 0})</h3>
              {reports.pdf_dir && (
                <button
                  onClick={() => api.openPath(reports.pdf_dir!)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-navy-700 hover:underline"
                >
                  <FolderOpen className="h-3.5 w-3.5" /> Open Folder
                </button>
              )}
            </div>
            <div className="max-h-72 space-y-2 overflow-y-auto">
              {!reports.pdf_reports || reports.pdf_reports.length === 0 ? (
                <div className="text-xs text-slate-400">No PDF reports generated for this date yet.</div>
              ) : (
                reports.pdf_reports.map((item) => (
                  <div key={item.path} className="flex items-center justify-between rounded-lg border border-slate-100 px-3 py-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      <FileText className="h-4 w-4 shrink-0 text-rose-700" />
                      <span className="truncate font-medium text-slate-800">{item.name}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-slate-400">{fmtSize(item.size_bytes)}</span>
                      <button onClick={() => api.openPath(item.path)} className="text-navy-700 hover:underline">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a href={api.downloadReportUrl(item.path)} download={item.name} className="text-slate-600 hover:text-slate-900">
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default ReportsView;
