
import React from "react";
import {
  Building2,
  ChevronLeft,
  ChevronRight,
  FileBarChart2,
  FileSpreadsheet,
  FolderOpen,
  LayoutDashboard,
  Play,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Users,
  X,
} from "lucide-react";
import { cn } from "./ui";
import type { JobState, UserInfo, ViewTab, WorkspaceInfo } from "../types";

interface Props {
  activeTab: ViewTab;
  onTabChange: (tab: ViewTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  workspace: WorkspaceInfo | null;
  job: JobState;
  currentUser: UserInfo | null;
  activeOrgId: string;
  onOpenOrgPicker: () => void;
  onOpenWorkspaceModal: () => void;
  onOpenWorkspaceFolder: () => void;
}

interface NavItem {
  id: ViewTab;
  label: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const NAV_GROUPS: { heading: string; items: NavItem[] }[] = [
  {
    heading: "Operations",
    items: [
      { id: "overview", label: "Command Overview", description: "Posture & queue telemetry", icon: LayoutDashboard },
      { id: "scan", label: "Scan & Intake", description: "Inoreader & manual ingest", icon: Play },
      { id: "review", label: "Advisory Review", description: "Triage, dedup & approve", icon: ShieldAlert },
    ],
  },
  {
    heading: "Outputs & Assets",
    items: [
      { id: "reports", label: "Reports & Archives", description: "Excel, Word & PDF bundles", icon: FileBarChart2 },
      { id: "files", label: "Workspace Files", description: "Inventory, lists & templates", icon: FileSpreadsheet },
    ],
  },
  {
    heading: "Administration",
    items: [
      { id: "settings", label: "API Keys & Tuning", description: "Integrations & thresholds", icon: SlidersHorizontal },
      { id: "users", label: "Users & Audit", description: "RBAC, orgs & audit trail", icon: Users, adminOnly: true },
    ],
  },
];

export const Sidebar: React.FC<Props> = ({
  activeTab,
  onTabChange,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  workspace,
  job,
  currentUser,
  activeOrgId,
  onOpenOrgPicker,
  onOpenWorkspaceModal,
  onOpenWorkspaceFolder,
}) => {
  const isAdmin = !currentUser || currentUser.role === "admin";
  const orgLabel = (workspace?.org_id || activeOrgId || "vil").toUpperCase();
  const onboardingReady = workspace?.onboarding_complete !== false;

  const content = (
    <div className="flex h-full flex-col bg-[#0D1422] text-slate-200">
      {/* Brand Header */}
      <div className="flex h-14 items-center justify-between border-b border-slate-800/90 px-3.5">
        <div className={cn("flex items-center gap-2.5 overflow-hidden", collapsed && "lg:justify-center")}>
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-300 shadow-inner">
            <ShieldAlert className="h-4 w-4" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="truncate text-xs font-bold tracking-wide text-slate-100">CTI ADVISORY STUDIO</div>
              <div className="truncate font-mono text-[10px] uppercase tracking-widest text-cyan-400/90">
                SOC Intelligence
              </div>
            </div>
          )}
        </div>
        <button
          onClick={onToggleCollapse}
          className="hidden rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100 lg:inline-flex"
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
        <button
          onClick={onCloseMobile}
          className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Organization Switcher Card */}
      <div className="border-b border-slate-800/80 p-3">
        <button
          onClick={() => {
            onOpenOrgPicker();
            onCloseMobile();
          }}
          title={`Active organization: ${orgLabel} (click to switch)`}
          className={cn(
            "flex w-full items-center justify-between rounded-lg border border-slate-800 bg-[#111927] px-2.5 py-2 text-left transition-all hover:border-cyan-500/40 hover:bg-[#162032]",
            collapsed && "lg:justify-center lg:px-2"
          )}
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-sky-500/15 text-sky-300">
              <Building2 className="h-3.5 w-3.5" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">Organization</div>
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-mono text-xs font-bold text-slate-100">{orgLabel}</span>
                  <span
                    className={cn(
                      "h-1.5 w-1.5 rounded-full",
                      onboardingReady ? "bg-emerald-400" : "bg-amber-400"
                    )}
                    title={onboardingReady ? "Onboarding complete" : "Onboarding needed"}
                  />
                </div>
              </div>
            )}
          </div>
          {!collapsed && (
            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-300">Switch</span>
          )}
        </button>
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
        {NAV_GROUPS.map((group) => {
          const items = group.items.filter((i) => !i.adminOnly || isAdmin);
          if (items.length === 0) return null;
          return (
            <div key={group.heading}>
              {!collapsed && (
                <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {group.heading}
                </div>
              )}
              <div className="space-y-1">
                {items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  const showRunningDot = item.id === "scan" && job.status === "running";
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        onTabChange(item.id);
                        onCloseMobile();
                      }}
                      title={collapsed ? item.label : undefined}
                      className={cn(
                        "group flex w-full items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-all",
                        active
                          ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-200 shadow-sm shadow-cyan-950/30"
                          : "border-transparent text-slate-400 hover:bg-[#162032] hover:text-slate-100",
                        collapsed && "lg:justify-center lg:px-2"
                      )}
                    >
                      <div className="relative shrink-0">
                        <Icon
                          className={cn(
                            "h-4 w-4 transition-colors",
                            active ? "text-cyan-300" : "text-slate-400 group-hover:text-slate-200"
                          )}
                        />
                        {showRunningDot && (
                          <span className="absolute -right-1 -top-1 flex h-2 w-2">
                            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-amber-400 opacity-75" />
                            <span className="relative inline-flex h-2 w-2 rounded-full bg-amber-400" />
                          </span>
                        )}
                      </div>
                      {!collapsed && (
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-xs font-semibold">{item.label}</div>
                          <div className="truncate text-[10px] text-slate-500 group-hover:text-slate-400">
                            {item.description}
                          </div>
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      {/* Workspace Directory Footer */}
      <div className="border-t border-slate-800/90 p-3">
        {!collapsed ? (
          <div className="rounded-lg border border-slate-800/90 bg-[#111927] p-2.5 text-[11px]">
            <div className="flex items-center justify-between text-slate-400">
              <span className="font-semibold uppercase tracking-wider text-[10px]">Workspace Root</span>
              <div className="flex items-center gap-1">
                <button
                  onClick={onOpenWorkspaceFolder}
                  title="Open workspace folder in Explorer"
                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={onOpenWorkspaceModal}
                  title="Switch workspace path"
                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                >
                  <RefreshCw className="h-3 w-3" />
                </button>
              </div>
            </div>
            <div
              className="mt-1 truncate font-mono text-[10px] text-slate-300"
              title={workspace?.workspace_dir || ""}
            >
              {workspace?.workspace_dir || "Initializing..."}
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-1.5">
            <button
              onClick={onOpenWorkspaceFolder}
              title="Open workspace folder in Explorer"
              className="rounded-lg p-2 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
            >
              <FolderOpen className="h-4 w-4" />
            </button>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop rail */}
      <aside
        className={cn(
          "hidden shrink-0 border-r border-slate-800/90 transition-[width] duration-200 lg:block",
          collapsed ? "w-16" : "w-64"
        )}
      >
        <div className="sticky top-0 h-screen">{content}</div>
      </aside>

      {/* Mobile slide-over rail */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" onClick={onCloseMobile} />
          <aside className="relative z-10 h-full w-68 max-w-[82vw] border-r border-slate-800 shadow-2xl">
            {content}
          </aside>
        </div>
      )}
    </>
  );
};
