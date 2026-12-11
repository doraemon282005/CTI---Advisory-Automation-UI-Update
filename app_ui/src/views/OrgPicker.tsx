import React, { useCallback, useEffect, useState } from "react";
import { Building2, CheckCircle2, Plus, AlertTriangle } from "lucide-react";
import { api } from "../api";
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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
      <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-navy-800 text-white">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-navy-900">Select Organization</h2>
              <p className="text-xs text-slate-500">
                Each organization has completely isolated files, SQLite databases, credentials, and reports.
              </p>
            </div>
          </div>
          {onClose && (
            <button onClick={onClose} className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-50">
              Close
            </button>
          )}
        </div>

        {err && <div className="mt-3 rounded-lg bg-rose-50 px-3 py-2 text-xs text-rose-700">{err}</div>}

        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {orgs.map((org) => {
            const active = org.org_id === activeOrgId;
            return (
              <button
                key={org.org_id}
                disabled={busy}
                onClick={() => handleChoose(org.org_id)}
                className={`flex flex-col items-start rounded-xl border p-3.5 text-left transition ${
                  active
                    ? "border-navy-800 bg-navy-800/5 ring-1 ring-navy-800"
                    : "border-slate-200 bg-white hover:border-navy-700 hover:bg-slate-50"
                }`}
              >
                <div className="flex w-full items-center justify-between">
                  <span className="text-sm font-bold text-navy-900">{org.display_name}</span>
                  {org.onboarding_complete ? (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                      <CheckCircle2 className="h-3 w-3" /> Ready
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
                      <AlertTriangle className="h-3 w-3" /> Onboarding Needed
                    </span>
                  )}
                </div>
                <span className="mt-1 font-mono text-[11px] text-slate-500">org_id: {org.org_id}</span>
              </button>
            );
          })}
        </div>

        {isAdmin && (
          <form onSubmit={handleCreate} className="mt-5 space-y-2.5 border-t border-slate-200 pt-4">
            <div className="text-xs font-bold text-slate-700">Create New Organization (Admin)</div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                type="text"
                required
                pattern="^[a-z0-9][a-z0-9_-]{1,40}$"
                placeholder="org_id (e.g. acme)"
                value={newOrgId}
                onChange={(e) => setNewOrgId(e.target.value)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono"
              />
              <input
                type="text"
                placeholder="Display Name (e.g. Acme Corp)"
                value={newDisplayName}
                onChange={(e) => setNewDisplayName(e.target.value)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-navy-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-navy-700 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" /> Add Organization
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
