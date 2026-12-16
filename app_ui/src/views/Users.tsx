import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Building2, KeyRound, Search, ShieldCheck, UserPlus, X } from "lucide-react";
import { api } from "../api";
import { Badge, Button, Card, cn } from "../components/ui";
import type { AuditEntry, OrgInfo, UserInfo, UserRole } from "../types";

export const UsersView: React.FC = () => {
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [orgs, setOrgs] = useState<OrgInfo[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("reviewer");
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const [resetTargetUser, setResetTargetUser] = useState<UserInfo | null>(null);
  const [resetPwValue, setResetPwValue] = useState("");
  const [resetBusy, setResetBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [uRes, aRes, oRes] = await Promise.all([api.listUsers(), api.getAudit(100), api.listOrgs()]);
      setUsers(uRes.users);
      setAudit(aRes.entries);
      setOrgs(oRes.orgs || []);
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Admin privileges required to view Users & Audit" });
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      await api.createUser({ username: username.trim(), password, role, display_name: displayName.trim() });
      setUsername("");
      setDisplayName("");
      setPassword("");
      setNotice({ type: "ok", text: "User account created." });
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Failed to create user" });
    }
  };

  const handleToggleDisable = async (u: UserInfo) => {
    setNotice(null);
    try {
      await api.updateUser(u.username, { disabled: !u.disabled });
      setNotice({ type: "ok", text: `Updated ${u.username}` });
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Update failed" });
    }
  };

  const handleRoleChange = async (u: UserInfo, newRole: UserRole) => {
    setNotice(null);
    try {
      await api.updateUser(u.username, { role: newRole });
      setNotice({ type: "ok", text: `Updated role for ${u.username}` });
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Role update failed" });
    }
  };

  const handleConfirmResetPw = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTargetUser || resetPwValue.length < 8) return;
    setResetBusy(true);
    setNotice(null);
    try {
      await api.resetUserPassword(resetTargetUser.username, resetPwValue);
      setNotice({ type: "ok", text: `Temporary password issued for ${resetTargetUser.username}` });
      setResetTargetUser(null);
      setResetPwValue("");
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Password reset failed" });
    } finally {
      setResetBusy(false);
    }
  };

  const handleToggleOrg = async (u: UserInfo, orgId: string) => {
    setNotice(null);
    const current = new Set(u.org_ids || ["vil"]);
    if (current.has(orgId)) {
      current.delete(orgId);
    } else {
      current.add(orgId);
    }
    try {
      await api.setUserOrgs(u.username, Array.from(current));
      setNotice({ type: "ok", text: `Updated organization memberships for ${u.username}` });
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Failed to update organization memberships" });
    }
  };

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter((a) => `${a.actor} ${a.action} ${a.entity} ${a.summary}`.toLowerCase().includes(q));
  }, [audit, auditFilter]);

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg">
        <h2 className="text-base font-semibold text-slate-100">Users & Security Audit Log</h2>
        <p className="mt-1 text-xs text-slate-400">
          Manage local PBKDF2-SHA256 (310k) accounts, RBAC roles, per-organization memberships, lockouts, and review
          security audit events.
        </p>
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

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card
          title={
            <span className="flex items-center gap-2">
              <UserPlus className="h-4 w-4 text-cyan-400" /> Add User
            </span>
          }
        >
          <form onSubmit={handleCreate} className="space-y-3 text-xs">
            <input
              type="text"
              required
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              placeholder="Display name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="password"
              required
              minLength={8}
              placeholder="Initial password (min 8 chars)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <select
              value={role}
              onChange={(e) => setRole(e.target.value as UserRole)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="reviewer">Reviewer / Analyst</option>
              <option value="viewer">Viewer (Read-Only)</option>
              <option value="admin">Admin</option>
            </select>
            <Button type="submit" variant="primary" className="w-full">
              Create Account
            </Button>
          </form>
        </Card>

        <Card
          className="lg:col-span-2"
          title={
            <span className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-cyan-400" /> Accounts ({users.length})
            </span>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Username</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2 pr-3">Organizations</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {users.map((u) => (
                  <tr key={u.username}>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-slate-100">{u.username}</td>
                    <td className="py-2.5 pr-3">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value as UserRole)}
                        className="rounded border border-slate-700 bg-[#0B111B] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                      >
                        <option value="admin">admin</option>
                        <option value="reviewer">reviewer</option>
                        <option value="viewer">viewer</option>
                      </select>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {orgs.map((o) => {
                          const assigned = (u.org_ids || []).includes(o.org_id);
                          return (
                            <button
                              key={o.org_id}
                              type="button"
                              onClick={() => handleToggleOrg(u, o.org_id)}
                              title={`Toggle ${o.org_id} access for ${u.username}`}
                              className={cn(
                                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium transition",
                                assigned
                                  ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                                  : "border-slate-800 bg-[#0B111B] text-slate-500 hover:border-slate-700 hover:text-slate-300"
                              )}
                            >
                              <Building2 className="h-2.5 w-2.5" />
                              {o.org_id}
                            </button>
                          );
                        })}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      {u.disabled ? (
                        <Badge label="Disabled" tone="danger" />
                      ) : u.locked ? (
                        <Badge label="Locked" tone="warn" />
                      ) : (
                        <Badge label="Active" tone="ok" />
                      )}
                    </td>
                    <td className="space-x-1.5 whitespace-nowrap py-2.5 text-right">
                      <Button
                        size="xs"
                        variant="secondary"
                        onClick={() => {
                          setResetTargetUser(u);
                          setResetPwValue("");
                        }}
                      >
                        <KeyRound className="h-3 w-3" /> Reset PW
                      </Button>
                      <Button size="xs" variant="secondary" onClick={() => handleToggleDisable(u)}>
                        {u.disabled ? "Enable" : "Disable"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <Card
        title={`Security Audit Log (${filteredAudit.length})`}
        action={
          <div className="relative w-60">
            <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
              placeholder="Filter actor, action, entity..."
              className="w-full rounded-lg border border-slate-700 bg-[#0B111B] py-1 pl-8 pr-2.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        }
      >
        <div className="max-h-72 overflow-y-auto text-xs">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Entity</th>
                <th className="py-2">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredAudit.map((a) => (
                <tr key={a.id} className="hover:bg-[#162032]/50">
                  <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-500">{a.ts}</td>
                  <td className="py-2 pr-3 font-medium text-slate-200">{a.actor}</td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-cyan-300">{a.action}</td>
                  <td className="py-2 pr-3 text-slate-400">{a.entity}</td>
                  <td className="py-2 text-slate-300">{a.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Inline Reset Password Modal */}
      {resetTargetUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <form
            onSubmit={handleConfirmResetPw}
            className="animate-fade-in w-full max-w-md rounded-xl border border-slate-800 bg-[#111927] p-5 shadow-2xl"
          >
            <div className="flex items-start justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">Reset Password</h3>
                <p className="mt-1 text-xs text-slate-400">
                  Issue a temporary password for{" "}
                  <span className="font-mono font-semibold text-cyan-300">{resetTargetUser.username}</span>.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setResetTargetUser(null)}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4">
              <label className="block text-xs font-medium text-slate-300">Temporary Password (min 8 chars)</label>
              <input
                type="password"
                required
                minLength={8}
                autoFocus
                value={resetPwValue}
                onChange={(e) => setResetPwValue(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setResetTargetUser(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={resetBusy || resetPwValue.length < 8}>
                {resetBusy ? "Resetting..." : "Update Password"}
              </Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
export default UsersView;
