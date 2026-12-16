import React, { useState } from "react";
import {
  Activity,
  Brain,
  CheckCircle2,
  Database,
  KeyRound,
  Loader2,
  LogIn,
  LogOut,
  Menu,
  Stethoscope,
  X,
} from "lucide-react";
import { api } from "../api";
import { Button, cn } from "./ui";
import type { JobState, UserInfo, ViewTab, WorkspaceInfo } from "../types";

interface Props {
  activeTab: ViewTab;
  onTabChange: (tab: ViewTab) => void;
  onOpenMobileNav: () => void;
  workspace: WorkspaceInfo | null;
  job: JobState;
  currentUser: UserInfo | null;
  wsModalOpen: boolean;
  onCloseWsModal: () => void;
  onShowLogin: () => void;
  onLogout: () => void;
  onSelectWorkspace: (dir: string) => Promise<void>;
}

const VIEW_TITLES: Record<ViewTab, { title: string; subtitle: string }> = {
  overview: { title: "Command Overview", subtitle: "Threat intelligence posture & stream analytics" },
  scan: { title: "Scan & Intake", subtitle: "Automated Inoreader sweep & manual bulletin intake" },
  review: { title: "Advisory Review", subtitle: "Triage, deduplication, enrichment & approval queue" },
  reports: { title: "Reports & Archives", subtitle: "Generated Excel workbooks, Word reports & PDFs" },
  files: { title: "Workspace Files", subtitle: "Organization watchlists, team mapping & templates" },
  settings: { title: "API Keys & Tuning", subtitle: "Windows Credential Manager & pipeline thresholds" },
  users: { title: "Users & Audit", subtitle: "Analyst RBAC, organization memberships & audit logs" },
};

export const TopStatusBar: React.FC<Props> = ({
  activeTab,
  onTabChange,
  onOpenMobileNav,
  workspace,
  job,
  currentUser,
  wsModalOpen,
  onCloseWsModal,
  onShowLogin,
  onLogout,
  onSelectWorkspace,
}) => {
  const [wsInput, setWsInput] = useState("");
  const [wsBusy, setWsBusy] = useState(false);
  const [wsErr, setWsErr] = useState<string | null>(null);

  const [diagOpen, setDiagOpen] = useState(false);
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagData, setDiagData] = useState<Record<string, any> | null>(null);
  const [diagErr, setDiagErr] = useState<string | null>(null);

  const inoOk = workspace?.providers.inoreader.configured;
  const geminiMode = workspace?.providers.gemini.mode;
  const nvdPacing = workspace?.providers.nvd.pacing_seconds ?? 6.5;
  const nvdKey = workspace?.providers.nvd.configured;
  const model = workspace?.relevance_model;
  const headerMeta = VIEW_TITLES[activeTab];

  const handleSwitch = async (target: string) => {
    if (!target.trim()) return;
    setWsBusy(true);
    setWsErr(null);
    try {
      await onSelectWorkspace(target.trim());
      onCloseWsModal();
    } catch (err: any) {
      setWsErr(err?.message || "Failed to switch workspace");
    } finally {
      setWsBusy(false);
    }
  };

  const runDiagnostics = async (withNetwork: boolean) => {
    setDiagOpen(true);
    setDiagBusy(true);
    setDiagErr(null);
    try {
      const res = await api.getDiagnostics(withNetwork);
      setDiagData(res);
    } catch (err: any) {
      setDiagErr(err?.message || "Diagnostics failed");
    } finally {
      setDiagBusy(false);
    }
  };

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#0B111B]/95 backdrop-blur-md">
        <div className="flex min-h-[56px] flex-wrap items-center justify-between gap-3 px-4 py-2 lg:px-6">
          {/* Left: Mobile drawer + Active view title */}
          <div className="flex items-center gap-3">
            <button
              onClick={onOpenMobileNav}
              className="rounded-lg border border-slate-800 bg-[#111927] p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-sm font-semibold tracking-tight text-slate-100">{headerMeta.title}</h1>
                {job.status === "running" && (
                  <button
                    onClick={() => onTabChange("scan")}
                    className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-200 transition hover:bg-amber-500/25"
                    title="View live pipeline execution"
                  >
                    <Activity className="h-3 w-3 animate-pulse text-amber-400" />
                    <span className="font-mono">
                      {job.stage} · {job.percent}%
                    </span>
                  </button>
                )}
              </div>
              <p className="hidden text-[11px] text-slate-400 sm:block">{headerMeta.subtitle}</p>
            </div>
          </div>

          {/* Right: Telemetry Pills, Diagnostics, Session */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-medium",
                inoOk
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/35 bg-rose-500/10 text-rose-300"
              )}
              title="Inoreader API Credentials"
            >
              <KeyRound className="h-3 w-3" />
              <span className="hidden xl:inline">Inoreader:</span> {inoOk ? "Ready" : "Missing"}
            </span>

            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-medium",
                geminiMode === "gemini"
                  ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-200"
                  : "border-slate-700 bg-slate-800/80 text-slate-300"
              )}
              title={`AI Evaluation Engine (${workspace?.providers.gemini.model || "fallback"})`}
            >
              <Brain className="h-3 w-3" />
              {geminiMode === "gemini" ? "Gemini" : "Rule Fallback"}
            </span>

            <span
              className={cn(
                "hidden items-center gap-1 rounded-md border px-2 py-1 font-mono font-medium md:inline-flex",
                nvdKey
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-200"
              )}
              title="NVD API 2.0 Request Pacing"
            >
              NVD {nvdPacing}s
            </span>

            <span
              className="hidden items-center gap-1.5 rounded-md border border-slate-800 bg-[#111927] px-2 py-1 font-mono text-slate-300 xl:inline-flex"
              title="Loaded Inventory & Watchlist Items"
            >
              <Database className="h-3 w-3 text-slate-400" />
              {workspace?.counts.inventory ?? 0}/{workspace?.counts.telecom ?? 0}/{workspace?.counts.vendor ?? 0}
            </span>

            <span
              className={cn(
                "hidden items-center gap-1 rounded-md border px-2 py-1 font-medium 2xl:inline-flex",
                model?.trained
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-800 bg-[#111927] text-slate-400"
              )}
              title={model?.status_label || "Naive Bayes RelevanceModel status"}
            >
              <CheckCircle2 className="h-3 w-3" />
              {model?.trained ? "Model Trained" : "Model Untrained"}
            </span>

            <button
              onClick={() => runDiagnostics(false)}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700/80 bg-[#111927] px-2 py-1 font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100"
              title="Run system & provider diagnostics"
            >
              <Stethoscope className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden md:inline">Diagnostics</span>
            </button>

            {currentUser ? (
              <button
                onClick={onLogout}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-[#162032] px-2.5 py-1 font-medium text-slate-200 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-200"
                title="Sign out of current session"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="font-mono">{currentUser.username}</span>
                <span className="rounded bg-slate-800 px-1 py-0.5 text-[10px] uppercase text-slate-400">
                  {currentUser.role}
                </span>
              </button>
            ) : (
              <Button variant="primary" size="xs" onClick={onShowLogin}>
                <LogIn className="h-3.5 w-3.5" />
                Sign In
              </Button>
            )}
          </div>
        </div>
      </header>

      {/* Workspace switcher modal */}
      {wsModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div role="dialog" aria-modal="true" aria-label="Switch or Create Workspace" className="animate-fade-in w-full max-w-lg rounded-xl border border-slate-800 bg-[#111927] p-5 shadow-2xl">
            <div className="flex items-start justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Switch or Create Workspace</h2>
                <p className="mt-1 text-xs text-slate-400">
                  Each workspace keeps isolated watchlists, templates, SQLite cache, and report folders.
                </p>
              </div>
              <button
                onClick={onCloseWsModal}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4">
              <label className="block text-xs font-medium text-slate-300">Workspace Directory Path</label>
              <input
                type="text"
                value={wsInput}
                onChange={(e) => setWsInput(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                placeholder={workspace?.workspace_dir || "C:\\Users\\...\\CTIAdvisoryStudio\\orgs\\vil"}
              />
            </div>
            {(workspace?.recent_workspaces?.length || 0) > 0 && (
              <div className="mt-3">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Recent Workspaces
                </div>
                <div className="mt-1.5 flex flex-col gap-1">
                  {workspace?.recent_workspaces.map((dir) => (
                    <button
                      key={dir}
                      onClick={() => handleSwitch(dir)}
                      disabled={wsBusy}
                      className="truncate rounded-lg border border-slate-800 bg-[#0B111B] px-2.5 py-1.5 text-left font-mono text-[11px] text-slate-300 transition hover:border-cyan-500/40 hover:bg-[#162032]"
                    >
                      {dir}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {wsErr && (
              <div className="mt-3 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {wsErr}
              </div>
            )}
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="secondary" onClick={onCloseWsModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                onClick={() => handleSwitch(wsInput)}
                disabled={wsBusy || !wsInput.trim()}
              >
                {wsBusy ? "Switching..." : "Load / Create Workspace"}
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* System Diagnostics Modal */}
      {diagOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div role="dialog" aria-modal="true" aria-label="System and Provider Diagnostics" className="animate-fade-in flex max-h-[85vh] w-full max-w-2xl flex-col rounded-xl border border-slate-800 bg-[#111927] shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Stethoscope className="h-4 w-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-slate-100">System & Provider Diagnostics</h2>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="xs"
                  variant="secondary"
                  disabled={diagBusy}
                  onClick={() => runDiagnostics(true)}
                >
                  {diagBusy && <Loader2 className="h-3 w-3 animate-spin" />}
                  Run Live Network Checks
                </Button>
                <button
                  onClick={() => setDiagOpen(false)}
                  className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-y-auto p-5">
              {diagBusy ? (
                <div className="flex items-center justify-center py-12 text-xs text-slate-400">
                  <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" /> Inspecting workspace & integrations...
                </div>
              ) : diagErr ? (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                  {diagErr}
                </div>
              ) : diagData ? (
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#070B12] p-4 font-mono text-[11px] leading-relaxed text-slate-200">
                  {JSON.stringify(diagData, null, 2)}
                </pre>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </>
  );
};
