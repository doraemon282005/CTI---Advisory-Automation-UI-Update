import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Building2, CheckCircle2, Plus, X } from "lucide-react";
import { api } from "../api";
import { Badge, Button, cn } from "../components/ui";
import type { OrgInfo, UserInfo } from "../types";

interface Props {
  currentUser: UserInfo | null;
  activeOrgId: string;
  onSelectOrg: (orgId: string) => Promise<void>;
  onClose?: () => void;
}

export const OrgPickerModal: React.FC<Props> = ({ currentUser, activeOrgId, onSelectOrg, onClose }) => {
  const [orgs, setOrgs] = useState<OrgInfo[]>([]);
  const [newOrgId, setNewOrgId] = useState("");
  const [newDisplayName, setNewDisplayName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.listOrgs();
      setOrgs(res.orgs);
    } catch (e: any) {
      setErr(e?.message || "Failed to load organizations");
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleChoose = async (orgId: string) => {
    setBusy(true);
    setErr(null);
    try {
      await onSelectOrg(orgId);
      onClose?.();
    } catch (e: any) {
      setErr(e?.message || "Failed to switch organization");
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const res = await api.createOrg(newOrgId.trim().toLowerCase(), newDisplayName.trim());
      setNewOrgId("");
      setNewDisplayName("");
      await load();
      await onSelectOrg(res.org.org_id);
      onClose?.();
    } catch (e: any) {
      setErr(e?.message || "Failed to create organization");
    } finally {
      setBusy(false);
    }
  };

  const isAdmin = !currentUser || currentUser.role === "admin";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="animate-fade-in w-full max-w-xl rounded-xl border border-slate-800 bg-[#111927] p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Select Organization</h2>
              <p className="text-xs text-slate-400">
                Strict per-org isolation for watchlists, SQLite databases, credentials, and reports.
              </p>
            </div>
          </div>
          {onClose && (
            <button
              onClick={onClose}
              className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        {err && (
          <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {err}
          </div>
        )}

        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {orgs.map((org) => {
            const active = org.org_id === activeOrgId;
            return (
              <button
                key={org.org_id}
                disabled={busy}
                onClick={() => handleChoose(org.org_id)}
                className={cn(
                  "flex flex-col items-start rounded-xl border p-3.5 text-left transition",
                  active
                    ? "border-cyan-500/60 bg-cyan-500/10 ring-1 ring-cyan-500/40"
                    : "border-slate-800 bg-[#0B111B] hover:border-slate-700 hover:bg-[#162032]"
                )}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-100">{org.display_name}</span>
                  {org.onboarding_complete ? (
                    <Badge
                      label={
                        <>
                          <CheckCircle2 className="h-3 w-3" /> Ready
                        </>
                      }
                      tone="ok"
                    />
                  ) : (
                    <Badge
                      label={
                        <>
                          <AlertTriangle className="h-3 w-3" /> Setup Needed
                        </>
                      }
                      tone="warn"
                    />
                  )}
                </div>
                <span className="mt-1 font-mono text-[11px] text-slate-400">org_id: {org.org_id}</span>
              </button>
            );
          })}
        </div>

        {isAdmin && (
          <form onSubmit={handleCreate} className="mt-5 space-y-2.5 border-t border-slate-800 pt-4">
            <div className="text-xs font-semibold text-slate-300">Create New Organization (Admin)</div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                type="text"
                required
                pattern="^[a-z0-9][a-z0-9_-]{1,40}$"
                placeholder="org_id (e.g. acme)"
                value={newOrgId}
                onChange={(e) => setNewOrgId(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <input
                type="text"
                placeholder="Display Name (e.g. Acme Corp)"
                value={newDisplayName}
                onChange={(e) => setNewDisplayName(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <Button type="submit" variant="primary" disabled={busy}>
                <Plus className="h-3.5 w-3.5" /> Add Organization
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
