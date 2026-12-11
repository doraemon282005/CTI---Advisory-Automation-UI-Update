import React, { useCallback, useEffect, useState } from "react";
import { Building2, KeyRound, ShieldCheck, UserPlus } from "lucide-react";
import { api } from "../api";
import type { AuditEntry, OrgInfo, UserInfo, UserRole } from "../types";

export const UsersView: React.FC = () => {
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [orgs, setOrgs] = useState<OrgInfo[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("reviewer");
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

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
      setNotice({ type: "ok", text: "User created." });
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

  const handleResetPw = async (u: UserInfo) => {
    const nextPw = window.prompt(`Enter temporary password (min 8 chars) for ${u.username}:`);
    if (!nextPw) return;
    setNotice(null);
    try {
      await api.resetUserPassword(u.username, nextPw);
      setNotice({ type: "ok", text: `Reset password for ${u.username}` });
      load();
    } catch (err: any) {
      setNotice({ type: "err", text: err?.message || "Password reset failed" });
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

  return (
    <div className="mx-auto max-w-[1440px] space-y-6 px-5 py-6">
      <div>
        <h2 className="text-lg font-bold text-navy-900">Users & Security Audit Log</h2>
        <p className="mt-1 text-xs text-slate-600">
          Manage local PBKDF2-SHA256 (310k) accounts, roles, lockouts, and review administrative audit trails.
        </p>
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <form onSubmit={handleCreate} className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="flex items-center gap-2 text-sm font-bold text-navy-900">
            <UserPlus className="h-4 w-4" /> Add User
          </h3>
          <input
            type="text"
            required
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
          />
          <input
            type="text"
            placeholder="Display name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
          />
          <input
            type="password"
            required
            minLength={8}
            placeholder="Initial password (min 8 chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
          />
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as UserRole)}
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
          >
            <option value="reviewer">Reviewer / Analyst</option>
            <option value="viewer">Viewer (Read-Only)</option>
            <option value="admin">Admin</option>
          </select>
          <button
            type="submit"
            className="w-full rounded-lg bg-navy-800 px-4 py-2 text-xs font-semibold text-white hover:bg-navy-700"
          >
            Create Account
          </button>
        </form>

        <div className="lg:col-span-2 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-navy-900">
            <ShieldCheck className="h-4 w-4" /> Accounts ({users.length})
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-3">Username</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2 pr-3">Organizations</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username} className="border-b border-slate-100">
                    <td className="py-2 pr-3 font-semibold text-slate-800">{u.username}</td>
                    <td className="py-2 pr-3">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value as UserRole)}
                        className="rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                      >
                        <option value="admin">admin</option>
                        <option value="reviewer">reviewer</option>
                        <option value="viewer">viewer</option>
                      </select>
                    </td>
                    <td className="py-2 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {orgs.map((o) => {
                          const assigned = (u.org_ids || []).includes(o.org_id);
                          return (
                            <button
                              key={o.org_id}
                              type="button"
                              onClick={() => handleToggleOrg(u, o.org_id)}
                              title={`Toggle ${o.org_id} access for ${u.username}`}
                              className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                                assigned
                                  ? "border-navy-300 bg-navy-50 text-navy-800"
                                  : "border-slate-200 bg-white text-slate-400 hover:text-slate-600"
                              }`}
                            >
                              <Building2 className="h-2.5 w-2.5" />
                              {o.org_id}
                            </button>
                          );
                        })}
                      </div>
                    </td>
                    <td className="py-2 pr-3">
                      {u.disabled ? (
                        <span className="rounded bg-rose-100 px-2 py-0.5 text-rose-700">Disabled</span>
                      ) : u.locked ? (
                        <span className="rounded bg-amber-100 px-2 py-0.5 text-amber-800">Locked</span>
                      ) : (
                        <span className="rounded bg-emerald-100 px-2 py-0.5 text-emerald-700">Active</span>
                      )}
                    </td>
                    <td className="py-2 text-right space-x-2">
                      <button
                        onClick={() => handleResetPw(u)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 text-[11px] hover:bg-slate-50"
                      >
                        <KeyRound className="h-3 w-3" /> Reset PW
                      </button>
                      <button
                        onClick={() => handleToggleDisable(u)}
                        className="rounded border border-slate-300 px-2 py-1 text-[11px] hover:bg-slate-50"
                      >
                        {u.disabled ? "Enable" : "Disable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="mb-3 text-sm font-bold text-navy-900">Audit Log (Latest {audit.length})</h3>
        <div className="max-h-72 overflow-y-auto text-xs">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-1.5 pr-3">Timestamp</th>
                <th className="py-1.5 pr-3">Actor</th>
                <th className="py-1.5 pr-3">Action</th>
                <th className="py-1.5 pr-3">Entity</th>
                <th className="py-1.5">Summary</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((a) => (
                <tr key={a.id} className="border-b border-slate-100">
                  <td className="py-1.5 pr-3 font-mono text-[11px] text-slate-500">{a.ts}</td>
                  <td className="py-1.5 pr-3 font-medium text-slate-800">{a.actor}</td>
                  <td className="py-1.5 pr-3 font-mono text-[11px] text-navy-800">{a.action}</td>
                  <td className="py-1.5 pr-3 text-slate-600">{a.entity}</td>
                  <td className="py-1.5 text-slate-600">{a.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
export default UsersView;
