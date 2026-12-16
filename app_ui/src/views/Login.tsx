import React, { useState } from "react";
import { KeyRound, Loader2, ShieldAlert } from "lucide-react";
import { api } from "../api";
import { Button } from "../components/ui";
import type { UserInfo } from "../types";

interface Props {
  onSuccess: (user: UserInfo) => void;
  onCancel?: () => void;
  forceChangeUser?: UserInfo | null;
}

export const LoginView: React.FC<Props> = ({ onSuccess, onCancel, forceChangeUser }) => {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pendingUser, setPendingUser] = useState<UserInfo | null>(forceChangeUser || null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api.login(username.trim(), password);
      if (res.user.must_change_password) {
        setCurrentPassword(password);
        setPendingUser(res.user);
      } else {
        onSuccess(res.user);
      }
    } catch (err: any) {
      setError(err?.message || "Login failed");
    } finally {
      setBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      if (pendingUser) {
        onSuccess({ ...pendingUser, must_change_password: false });
      }
    } catch (err: any) {
      setError(err?.message || "Failed to update password");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="animate-fade-in w-full max-w-md rounded-xl border border-slate-800 bg-[#111927] p-6 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
            {pendingUser ? <KeyRound className="h-5 w-5" /> : <ShieldAlert className="h-5 w-5" />}
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              {pendingUser ? "Password Change Required" : "Sign in to CTI Advisory Studio"}
            </h2>
            <p className="text-xs text-slate-400">
              {pendingUser
                ? `First-time login for ${pendingUser.username}. Set a personal password.`
                : "Authenticate with your analyst or administrator credentials."}
            </p>
          </div>
        </div>

        {error && (
          <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200">
            {error}
          </div>
        )}

        {pendingUser ? (
          <form onSubmit={handleChangePassword} className="mt-4 space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-300">New Password (min 8 chars)</label>
              <input
                type="password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Confirm New Password</label>
              <input
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button type="submit" variant="primary" disabled={busy}>
                {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Update Password
              </Button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleLogin} className="mt-4 space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-300">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin or analyst1"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              {onCancel && (
                <Button type="button" variant="secondary" onClick={onCancel}>
                  Cancel
                </Button>
              )}
              <Button type="submit" variant="primary" disabled={busy}>
                {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />} Sign In
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
export default LoginView;
