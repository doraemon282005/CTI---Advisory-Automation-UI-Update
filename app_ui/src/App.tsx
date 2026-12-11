import React, { useCallback, useEffect, useState } from "react";
import { api, getSessionToken, setSessionToken } from "./api";
import { ToastContainer, useToasts } from "./components/toast";
import { TopStatusBar } from "./components/TopStatusBar";
import { useJob } from "./components/useJob";
import type { UserInfo, ViewTab, WorkspaceInfo } from "./types";
import { DailyScanView } from "./views/DailyScanView";
import { FilesTemplatesView } from "./views/FilesTemplatesView";
import { LoginView } from "./views/Login";
import { OrgPickerModal } from "./views/OrgPicker";
import { ReportsView } from "./views/Reports";
import { ReviewAdvisoriesView } from "./views/ReviewAdvisoriesView";
import { SettingsView } from "./views/SettingsView";
import { UsersView } from "./views/Users";

export function App() {
  const [activeTab, setActiveTab] = useState<ViewTab>("scan");
  const [workspace, setWorkspace] = useState<WorkspaceInfo | null>(null);
  const [currentUser, setCurrentUser] = useState<UserInfo | null>(null);
  const [activeOrgId, setActiveOrgId] = useState<string>("vil");
  const [showLogin, setShowLogin] = useState<boolean>(false);
  const [showOrgPicker, setShowOrgPicker] = useState<boolean>(false);
  const { toasts, pushToast, dismissToast } = useToasts();

  const refreshWorkspace = useCallback(async () => {
    try {
      const info = await api.getWorkspace();
      setWorkspace(info);
      if (info.org_id) {
        setActiveOrgId(info.org_id);
      }
    } catch (err: any) {
      if (String(err?.message || "").toLowerCase().includes("authentication")) {
        setShowLogin(true);
      }
    }
  }, []);

  const sseAuthKey = workspace ? `${currentUser?.username || "desktop"}:${activeOrgId}` : "";
  const { job, setJob } = useJob(refreshWorkspace, sseAuthKey);

  useEffect(() => {
    refreshWorkspace();
    if (getSessionToken()) {
      api
        .me()
        .then((res) => {
          setCurrentUser(res.user);
          if (res.user.active_org_id) {
            setActiveOrgId(res.user.active_org_id);
          }
        })
        .catch(() => setSessionToken(null));
    }
  }, [refreshWorkspace]);

  const handleSelectWorkspace = async (dir: string) => {
    const info = await api.selectWorkspace(dir);
    setWorkspace(info);
    pushToast("ok", `Switched workspace to ${info.workspace_dir}`);
  };

  const handleSelectOrg = async (orgId: string) => {
    const res = await api.selectOrg(orgId);
    setActiveOrgId(res.active_org_id);
    setWorkspace(res.workspace);
    pushToast("ok", `Switched organization to ${res.active_org_id.toUpperCase()}`);
    if (!res.workspace.onboarding_complete) {
      setActiveTab("files");
      pushToast("err", `Upload required onboarding files for ${res.active_org_id.toUpperCase()} before scanning.`);
    }
  };

  const handleRunDaily = async (opts: { hours?: number; force: boolean; dry_run_merges: boolean; end_at_now?: boolean }) => {
    const snap = await api.runDaily(opts);
    setJob({ ...snap, logs: [] });
  };

  const handleGenerateAdvisories = async (targetDate: string) => {
    const snap = await api.processReviewed(targetDate);
    setJob({ ...snap, logs: [] });
  };

  const handleRefreshReports = async () => {
    const snap = await api.refreshReports();
    setJob({ ...snap, logs: [] });
  };

  const handleCancelJob = async () => {
    await api.cancelJob();
  };

  const handleLogout = async () => {
    await api.logout();
    setCurrentUser(null);
    setActiveOrgId("vil");
    pushToast("ok", "Signed out");
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <TopStatusBar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        workspace={workspace}
        job={job}
        currentUser={currentUser}
        activeOrgId={activeOrgId}
        onOpenOrgPicker={() => setShowOrgPicker(true)}
        onShowLogin={() => setShowLogin(true)}
        onLogout={handleLogout}
        onSelectWorkspace={handleSelectWorkspace}
        onOpenWorkspaceFolder={() => workspace && api.openPath(workspace.workspace_dir)}
      />

      {workspace && workspace.onboarding_complete === false && (
        <div className="mx-auto mt-3 max-w-[1440px] px-5">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-900">
            <span>
              <strong>Onboarding required for {activeOrgId.toUpperCase()}:</strong> Upload valid inventory, watchlists, team mapping, and templates in{" "}
              <em>Files & Templates</em> ({workspace.missing_or_invalid?.join(", ")}). Nothing falls back to VIL.
            </span>
            <button
              onClick={() => setActiveTab("files")}
              className="rounded-lg bg-amber-800 px-3 py-1 font-semibold text-white hover:bg-amber-700"
            >
              Go to Files & Templates
            </button>
          </div>
        </div>
      )}

      <main>
        {activeTab === "scan" && (
          <DailyScanView
            job={job}
            workspace={workspace}
            onRunDaily={handleRunDaily}
            onRefreshReports={handleRefreshReports}
            onCancelJob={handleCancelJob}
            onGoToReview={() => setActiveTab("review")}
            onGoToSettings={() => setActiveTab("settings")}
          />
        )}
        {activeTab === "review" && (
          <ReviewAdvisoriesView
            job={job}
            onGenerateAdvisories={handleGenerateAdvisories}
            onDataChanged={refreshWorkspace}
          />
        )}
        {activeTab === "reports" && (
          <ReportsView
            job={job}
            onGenerateAdvisories={handleGenerateAdvisories}
            onRefreshReports={handleRefreshReports}
          />
        )}
        {activeTab === "files" && <FilesTemplatesView onWorkspaceChanged={refreshWorkspace} />}
        {activeTab === "settings" && <SettingsView onSettingsSaved={refreshWorkspace} />}
        {activeTab === "users" && <UsersView />}
      </main>

      {(showLogin || currentUser?.must_change_password) && (
        <LoginView
          forceChangeUser={currentUser?.must_change_password ? currentUser : null}
          onCancel={currentUser?.must_change_password ? undefined : () => setShowLogin(false)}
          onSuccess={(user) => {
            setCurrentUser(user);
            setShowLogin(false);
            if (user.active_org_id) {
              setActiveOrgId(user.active_org_id);
            }
            setShowOrgPicker(true);
            refreshWorkspace();
            pushToast("ok", `Signed in as ${user.username} (${user.role})`);
          }}
        />
      )}

      {showOrgPicker && (
        <OrgPickerModal
          currentUser={currentUser}
          activeOrgId={activeOrgId}
          onSelectOrg={handleSelectOrg}
          onClose={() => setShowOrgPicker(false)}
        />
      )}

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default App;
