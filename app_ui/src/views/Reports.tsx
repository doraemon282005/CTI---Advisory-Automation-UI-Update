import React, { useCallback, useEffect, useState } from "react";
import { Download, ExternalLink, FileSpreadsheet, FileText, FolderOpen, RefreshCw, Sparkles } from "lucide-react";
import { api } from "../api";
import { Badge, Button, Card, EmptyState } from "../components/ui";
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
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Generated Reports & Archives</h2>
            <p className="mt-1 text-xs text-slate-400">
              Daily Excel workbooks, branded Word (.docx) detailed advisories, PDF exports, and Master archive workbooks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedDate}
              onChange={(e) => setSelectedDate(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs font-semibold text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              {dates.length === 0 ? (
                <option value="">No scan dates</option>
              ) : (
                dates.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))
              )}
            </select>
            <Button variant="secondary" onClick={() => onRefreshReports()} disabled={busy}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh All
            </Button>
            <Button
              variant="primary"
              onClick={() => selectedDate && onGenerateAdvisories(selectedDate)}
              disabled={busy || !selectedDate}
            >
              <Sparkles className="h-3.5 w-3.5" /> Generate Advisories & PDFs
            </Button>
          </div>
        </div>
      </Card>

      {err && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">{err}</div>
      )}

      {!reports ? (
        <EmptyState
          icon={FileSpreadsheet}
          title="No Reports Available Yet"
          description="Select a scan date or run a Daily Scan to inspect generated workbooks and advisory reports."
        />
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <Card
            title={`Daily Workbooks (${reports.daily_workbooks.length})`}
            action={
              <Button size="xs" variant="ghost" onClick={() => api.openPath(reports.day_dir)}>
                <FolderOpen className="h-3.5 w-3.5 text-amber-400" /> Open Folder
              </Button>
            }
          >
            {reports.daily_workbooks.length === 0 ? (
              <p className="text-xs text-slate-500">No daily workbooks found for this date.</p>
            ) : (
              <div className="space-y-2">
                {reports.daily_workbooks.map((item) => (
                  <div
                    key={item.path}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#0B111B]/80 px-3 py-2 text-xs transition hover:border-slate-700"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileSpreadsheet className="h-4 w-4 shrink-0 text-emerald-400" />
                      <span className="truncate font-medium text-slate-200">{item.name}</span>
                      {item.category === "published" && <Badge label="Published" tone="info" />}
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="font-mono text-[11px] text-slate-500">{fmtSize(item.size_bytes)}</span>
                      <button
                        onClick={() => api.openPath(item.path)}
                        className="text-cyan-400 hover:text-cyan-300"
                        title="Open in Excel"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a
                        href={api.downloadReportUrl(item.path)}
                        download={item.name}
                        className="text-slate-400 hover:text-slate-100"
                        title="Download"
                      >
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title={`Master Archives (${reports.masters.length})`}>
            {reports.masters.length === 0 ? (
              <p className="text-xs text-slate-500">No master workbooks created yet.</p>
            ) : (
              <div className="space-y-2">
                {reports.masters.map((item) => (
                  <div
                    key={item.path}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#0B111B]/80 px-3 py-2 text-xs transition hover:border-slate-700"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileSpreadsheet className="h-4 w-4 shrink-0 text-cyan-400" />
                      <span className="truncate font-medium text-slate-200">{item.name}</span>
                      {item.category === "published" && <Badge label="Master Published" tone="purple" />}
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="font-mono text-[11px] text-slate-500">{fmtSize(item.size_bytes)}</span>
                      <button
                        onClick={() => api.openPath(item.path)}
                        className="text-cyan-400 hover:text-cyan-300"
                        title="Open in Excel"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a
                        href={api.downloadReportUrl(item.path)}
                        download={item.name}
                        className="text-slate-400 hover:text-slate-100"
                        title="Download"
                      >
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card
            title={`Word Detailed Reports (${reports.word_reports.length})`}
            action={
              <Button size="xs" variant="ghost" onClick={() => api.openPath(reports.word_dir)}>
                <FolderOpen className="h-3.5 w-3.5 text-amber-400" /> Open Folder
              </Button>
            }
          >
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
              {reports.word_reports.length === 0 ? (
                <div className="text-xs text-slate-500">No Word reports generated for this date yet.</div>
              ) : (
                reports.word_reports.map((item) => (
                  <div
                    key={item.path}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#0B111B]/80 px-3 py-2 text-xs transition hover:border-slate-700"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileText className="h-4 w-4 shrink-0 text-sky-400" />
                      <span className="truncate font-medium text-slate-200">{item.name}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="font-mono text-[11px] text-slate-500">{fmtSize(item.size_bytes)}</span>
                      <button onClick={() => api.openPath(item.path)} className="text-cyan-400 hover:text-cyan-300">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a
                        href={api.downloadReportUrl(item.path)}
                        download={item.name}
                        className="text-slate-400 hover:text-slate-100"
                      >
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>

          <Card
            title={`PDF Advisory Reports (${reports.pdf_reports?.length || 0})`}
            action={
              reports.pdf_dir ? (
                <Button size="xs" variant="ghost" onClick={() => api.openPath(reports.pdf_dir!)}>
                  <FolderOpen className="h-3.5 w-3.5 text-amber-400" /> Open Folder
                </Button>
              ) : undefined
            }
          >
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
              {!reports.pdf_reports || reports.pdf_reports.length === 0 ? (
                <div className="text-xs text-slate-500">No PDF reports generated for this date yet.</div>
              ) : (
                reports.pdf_reports.map((item) => (
                  <div
                    key={item.path}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#0B111B]/80 px-3 py-2 text-xs transition hover:border-slate-700"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileText className="h-4 w-4 shrink-0 text-rose-400" />
                      <span className="truncate font-medium text-slate-200">{item.name}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="font-mono text-[11px] text-slate-500">{fmtSize(item.size_bytes)}</span>
                      <button onClick={() => api.openPath(item.path)} className="text-cyan-400 hover:text-cyan-300">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                      <a
                        href={api.downloadReportUrl(item.path)}
                        download={item.name}
                        className="text-slate-400 hover:text-slate-100"
                      >
                        <Download className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
};
export default ReportsView;
