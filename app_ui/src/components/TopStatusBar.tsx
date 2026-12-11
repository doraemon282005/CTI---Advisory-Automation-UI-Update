import React, { useState } from "react";
import {
  Activity,
  Brain,
  Building2,
  CheckCircle2,
  Database,
  FileBarChart2,
  FileSpreadsheet,
  FolderOpen,
  KeyRound,
  LogIn,
  LogOut,
  Play,
  ShieldAlert,
  SlidersHorizontal,
  Users,
} from "lucide-react";
import type { JobState, UserInfo, ViewTab, WorkspaceInfo } from "../types";

interface Props {
  activeTab: ViewTab;
  onTabChange: (tab: ViewTab) => void;
  workspace: WorkspaceInfo | null;
  job: JobState;
  currentUser: UserInfo | null;
  activeOrgId: string;
  onOpenOrgPicker: () => void;
  onShowLogin: () => void;
  onLogout: () => void;
  onSelectWorkspace: (dir: string) => Promise<void>;
  onOpenWorkspaceFolder: () => void;
}

const TABS: { id: ViewTab; label: string; icon: React.ComponentType<{ className?: string }>; adminOnly?: boolean }[] = [
  { id: "scan", label: "Run Daily Scan", icon: Play },
  { id: "review", label: "Review Advisories", icon: ShieldAlert },
  { id: "reports", label: "Reports", icon: FileBarChart2 },
  { id: "files", label: "Files & Templates", icon: FileSpreadsheet },
  { id: "settings", label: "API Keys & Settings", icon: SlidersHorizontal },
  { id: "users", label: "Users & Audit", icon: Users, adminOnly: true },
];

export const TopStatusBar: React.FC<Props> = ({
  activeTab,
  onTabChange,
  workspace,
  job,
  currentUser,
  activeOrgId,
  onOpenOrgPicker,
  onShowLogin,
  onLogout,
  onSelectWorkspace,
  onOpenWorkspaceFolder,
}) => {
  const [wsModalOpen, setWsModalOpen] = useState(false);
  const [wsInput, setWsInput] = useState("");
  const [wsBusy, setWsBusy] = useState(false);
  const [wsErr, setWsErr] = useState<string | null>(null);

  const inoOk = workspace?.providers.inoreader.configured;
  const geminiMode = workspace?.providers.gemini.mode;
  const nvdPacing = workspace?.providers.nvd.pacing_seconds ?? 6.5;
  const nvdKey = workspace?.providers.nvd.configured;
  const model = workspace?.relevance_model;

  const handleSwitch = async (target: string) => {
    if (!target.trim()) return;
    setWsBusy(true);
    setWsErr(null);
    try {
      await onSelectWorkspace(target.trim());
      setWsModalOpen(false);
    } catch (err: any) {
      setWsErr(err?.message || "Failed to switch workspace");
    } finally {
      setWsBusy(false);
    }
  };

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white shadow-sm">
      {/* Upper brand + readiness strip */}
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-5 py-2.5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-navy-800 text-white shadow-sm">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold tracking-tight text-navy-900">CTI Advisory Studio</h1>
              {job.status === "running" && (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800">
                  <Activity className="h-3 w-3 animate-pulse" />
                  {job.stage} ({job.percent}%)
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 text-xs text-slate-500">
              <span className="max-w-[340px] truncate" title={workspace?.workspace_dir || ""}>
                Workspace: {workspace?.workspace_dir || "Loading..."}
              </span>
              <button
                onClick={onOpenWorkspaceFolder}
                className="rounded px-1 py-0.5 text-navy-700 hover:bg-slate-100"
                title="Open workspace folder in Explorer"
              >
                <FolderOpen className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => {
                  setWsInput(workspace?.workspace_dir || "");
                  setWsErr(null);
                  setWsModalOpen(true);
                }}
                className="rounded px-1.5 py-0.5 text-[11px] font-medium text-navy-700 hover:bg-slate-100"
              >
                Switch
              </button>
            </div>
          </div>
        </div>

        {/* Readiness Pills */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
              inoOk
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-rose-200 bg-rose-50 text-rose-700"
            }`}
            title="Inoreader API Credentials"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Inoreader: {inoOk ? "Ready" : "Missing Keys"}
          </span>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
              geminiMode === "gemini"
                ? "border-sky-200 bg-sky-50 text-sky-800"
                : "border-slate-200 bg-slate-100 text-slate-700"
            }`}
            title="AI Evaluation Engine"
          >
            <Brain className="h-3.5 w-3.5" />
            {geminiMode === "gemini" ? "Gemini Active" : "Rule Fallback"}
          </span>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
              nvdKey
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-amber-200 bg-amber-50 text-amber-800"
            }`}
            title="NVD API 2.0 Request Pacing"
          >
            NVD: {nvdPacing}s{nvdKey ? " (Key)" : " (No Key)"}
          </span>

          <span
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-medium text-slate-700"
            title="Loaded Inventory & Watchlist Items"
          >
            <Database className="h-3.5 w-3.5 text-slate-500" />
            Inv: {workspace?.counts.inventory ?? 0} · Tel: {workspace?.counts.telecom ?? 0} · Ven:{" "}
            {workspace?.counts.vendor ?? 0}
          </span>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
              model?.trained
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-slate-200 bg-slate-50 text-slate-600"
            }`}
            title="Naive Bayes RelevanceModel status"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Model: {model?.trained ? "Trained" : "Need >=5 Sel & >=5 Rej"}
          </span>

          <button
            onClick={onOpenOrgPicker}
            className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 font-semibold text-sky-900 hover:bg-sky-100"
            title="Switch active organization"
          >
            <Building2 className="h-3.5 w-3.5" />
            Org: {(workspace?.org_id || activeOrgId || "vil").toUpperCase()}
          </button>

          {currentUser ? (
            <button
              onClick={onLogout}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
              title="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
              {currentUser.username} ({currentUser.role})
            </button>
          ) : (
            <button
              onClick={onShowLogin}
              className="inline-flex items-center gap-1.5 rounded-full border border-navy-700/20 bg-navy-800/5 px-2.5 py-1 font-medium text-navy-800 hover:bg-navy-800/10"
              title="Sign in as admin or analyst"
            >
              <LogIn className="h-3.5 w-3.5" />
              Sign In
            </button>
          )}
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="border-t border-slate-100 bg-slate-50/70">
        <nav className="mx-auto flex max-w-[1440px] gap-1 px-5">
          {TABS.filter((t) => !t.adminOnly || !currentUser || currentUser.role === "admin").map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => onTabChange(tab.id)}
                className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
                  active
                    ? "border-navy-800 bg-white text-navy-900"
                    : "border-transparent text-slate-600 hover:bg-white/60 hover:text-slate-900"
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Workspace switcher modal */}
      {wsModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div className="w-full max-w-lg rounded-xl bg-white p-5 shadow-xl">
            <h2 className="text-base font-bold text-slate-900">Switch or Create Workspace</h2>
            <p className="mt-1 text-xs text-slate-500">
              Each workspace maintains its own templates, watchlists, SQLite cache, reports, and credential profile.
              Missing templates are automatically seeded from predefined defaults.
            </p>
            <div className="mt-3">
              <label className="block text-xs font-semibold text-slate-700">Workspace Directory Path</label>
              <input
                type="text"
                value={wsInput}
                onChange={(e) => setWsInput(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-navy-700 focus:outline-none"
                placeholder="C:\Users\...\CTIAdvisoryStudio\workspaces\default"
              />
            </div>
            {(workspace?.recent_workspaces?.length || 0) > 0 && (
              <div className="mt-3">
                <div className="text-xs font-semibold text-slate-600">Recent Workspaces</div>
                <div className="mt-1.5 flex flex-col gap-1">
                  {workspace?.recent_workspaces.map((dir) => (
                    <button
                      key={dir}
                      onClick={() => handleSwitch(dir)}
                      disabled={wsBusy}
                      className="truncate rounded-md border border-slate-200 px-2.5 py-1.5 text-left text-xs text-slate-700 hover:bg-slate-50"
                    >
                      {dir}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {wsErr && (
              <div className="mt-3 rounded-md bg-rose-50 px-3 py-2 text-xs text-rose-700">{wsErr}</div>
            )}
            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => setWsModalOpen(false)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                onClick={() => handleSwitch(wsInput)}
                disabled={wsBusy || !wsInput.trim()}
                className="rounded-lg bg-navy-800 px-4 py-1.5 text-xs font-semibold text-white hover:bg-navy-700 disabled:opacity-50"
              >
                {wsBusy ? "Switching..." : "Load / Create Workspace"}
              </button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
};
