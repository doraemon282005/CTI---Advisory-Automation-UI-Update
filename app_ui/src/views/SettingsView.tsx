import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Eye, EyeOff, Loader2, PlugZap, Save, XCircle } from "lucide-react";
import { api } from "../api";
import { Button, Card, cn } from "../components/ui";
import type { ProviderTestResult, SettingsPayload } from "../types";

interface Props {
  onSettingsSaved: () => void;
}

export const SettingsView: React.FC<Props> = ({ onSettingsSaved }) => {
  const [settings, setSettings] = useState<SettingsPayload["settings"] | null>(null);
  const [maskedSecrets, setMaskedSecrets] = useState<SettingsPayload["secrets"]>({});
  const [secretInputs, setSecretInputs] = useState<Record<string, string>>({});
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [testResults, setTestResults] = useState<Record<string, ProviderTestResult>>({});
  const [testing, setTesting] = useState<Record<string, boolean>>({});
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.getSettings();
      setSettings(res.settings);
      setMaskedSecrets(res.secrets);
      const initInputs: Record<string, string> = {};
      for (const [k, info] of Object.entries(res.secrets)) {
        initInputs[k] = info.configured ? info.masked : "";
      }
      setSecretInputs(initInputs);
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Failed to load settings" });
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleSave = async () => {
    if (!settings) return;
    setSaving(true);
    setNotice(null);
    try {
      const res = await api.saveSettings(settings, secretInputs);
      setSettings(res.settings);
      setMaskedSecrets(res.secrets);
      const nextInputs: Record<string, string> = {};
      for (const [k, info] of Object.entries(res.secrets)) {
        nextInputs[k] = info.configured ? info.masked : "";
      }
      setSecretInputs(nextInputs);
      setNotice({
        type: "ok",
        text: "Settings saved (non-secret parameters in workspace config.json; credentials stored in Windows Credential Manager).",
      });
      onSettingsSaved();
    } catch (e: any) {
      setNotice({ type: "err", text: e?.message || "Failed to save settings" });
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (provider: string) => {
    if (!settings) return;
    setTesting((p) => ({ ...p, [provider]: true }));
    try {
      const res = await api.testConnection(provider, settings, secretInputs);
      setTestResults((p) => ({ ...p, [provider]: res }));
    } catch (e: any) {
      setTestResults((p) => ({
        ...p,
        [provider]: { ok: false, provider, latency_ms: 0, message: e?.message || "Test failed" },
      }));
    } finally {
      setTesting((p) => ({ ...p, [provider]: false }));
    }
  };

  const renderSecretField = (label: string, key: string, placeholder = "") => {
    const info = maskedSecrets[key];
    const show = Boolean(revealed[key]);
    return (
      <div>
        <div className="flex items-center justify-between gap-2">
          <label className="text-xs font-medium text-slate-300">{label}</label>
          <span className={cn("font-mono text-[10px]", info?.configured ? "text-emerald-400" : "text-slate-500")}>
            {info?.configured ? `Stored (${info.masked})` : "Not set"}
          </span>
        </div>
        <div className="relative mt-1">
          <input
            type={show ? "text" : "password"}
            value={secretInputs[key] ?? ""}
            onFocus={() => {
              if ((secretInputs[key] || "").startsWith("\u2022\u2022\u2022\u2022")) {
                setSecretInputs((p) => ({ ...p, [key]: "" }));
              }
            }}
            onChange={(e) => setSecretInputs((p) => ({ ...p, [key]: e.target.value }))}
            placeholder={
              placeholder || (info?.configured ? "Leave blank/masked to keep stored value" : "Enter credential...")
            }
            className="w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 pr-9 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setRevealed((p) => ({ ...p, [key]: !p[key] }))}
            className="absolute right-2 top-1.5 text-slate-400 hover:text-slate-200"
            title={show ? "Hide" : "Reveal typed text"}
          >
            {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        </div>
      </div>
    );
  };

  const renderTestButton = (provider: string) => {
    const res = testResults[provider];
    const busy = testing[provider];
    return (
      <div className="flex flex-wrap items-center gap-3 pt-1">
        <Button type="button" size="xs" variant="secondary" onClick={() => handleTest(provider)} disabled={busy}>
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5 text-cyan-400" />}
          Test Connection
        </Button>
        {res && (
          <span
            className={cn(
              "inline-flex items-center gap-1.5 text-xs font-medium",
              res.ok ? "text-emerald-300" : "text-rose-300"
            )}
          >
            {res.ok ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-rose-400" />}
            {res.message}
            {res.latency_ms > 0 ? <span className="font-mono text-[11px]">({res.latency_ms} ms)</span> : ""}
          </span>
        )}
      </div>
    );
  };

  if (!settings) {
    return (
      <div className="flex items-center justify-center py-20 text-xs text-slate-400">
        <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" /> Loading settings...
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg">
        <div>
          <h2 className="text-base font-semibold text-slate-100">API Keys & Pipeline Settings</h2>
          <p className="mt-1 text-xs text-slate-400">
            Secrets are persisted exclusively in Windows Credential Manager per organization profile and never written to
            config.json.
          </p>
        </div>
        <Button variant="primary" size="md" onClick={handleSave} disabled={saving}>
          <Save className="h-4 w-4" />
          {saving ? "Saving..." : "Save Settings"}
        </Button>
      </div>

      {notice && (
        <div
          className={cn(
            "rounded-xl border px-4 py-3 text-xs font-medium",
            notice.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          )}
        >
          {notice.text}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Inoreader */}
        <Card title="Inoreader Feed Source" subtitle="Required for live scheduled or ad-hoc RSS/feed collection">
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {renderSecretField("App ID", "INOREADER_APP_ID")}
              {renderSecretField("App Key", "INOREADER_APP_KEY")}
              {renderSecretField("Bearer / Auth Token", "INOREADER_TOKEN", "Optional if Email + Password set")}
              {renderSecretField("Account Email", "INOREADER_EMAIL")}
              {renderSecretField("Account Password", "INOREADER_PASSWORD")}
              <div>
                <label className="text-xs font-medium text-slate-300">Stream ID</label>
                <input
                  type="text"
                  value={settings.inoreader.stream_id}
                  onChange={(e) =>
                    setSettings({ ...settings, inoreader: { ...settings.inoreader, stream_id: e.target.value } })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-4 text-xs text-slate-300">
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={settings.inoreader.fetch_full_web}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      inoreader: { ...settings.inoreader, fetch_full_web: e.target.checked },
                    })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Fetch Full Web Article Content
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={settings.inoreader.verify_ssl}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      inoreader: { ...settings.inoreader, verify_ssl: e.target.checked },
                    })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Verify TLS Certificates
              </label>
            </div>
            {renderTestButton("inoreader")}
          </div>
        </Card>

        {/* Gemini */}
        <Card title="Google Gemini AI Triage & Translation" subtitle="Primary structured evaluator with automatic rule fallback">
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">{renderSecretField("Gemini API Key", "GEMINI_API_KEY")}</div>
              <div>
                <label className="text-xs font-medium text-slate-300">Model Name</label>
                <input
                  type="text"
                  value={settings.gemini.model}
                  onChange={(e) =>
                    setSettings({ ...settings, gemini: { ...settings.gemini, model: e.target.value } })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="text-xs font-medium text-slate-300">Requests Per Minute</label>
                <input
                  type="number"
                  min={1}
                  max={120}
                  value={settings.gemini.requests_per_minute}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      gemini: { ...settings.gemini, requests_per_minute: Number(e.target.value) || 12 },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-4 text-xs text-slate-300">
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={settings.gemini.verify_ssl}
                  onChange={(e) =>
                    setSettings({ ...settings, gemini: { ...settings.gemini, verify_ssl: e.target.checked } })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Verify TLS Certificates
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={settings.gemini.use_fallback_if_missing}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      gemini: { ...settings.gemini, use_fallback_if_missing: e.target.checked },
                    })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Deterministic Rule Fallback if Missing/Error
              </label>
            </div>
            {renderTestButton("gemini")}
          </div>
        </Card>

        {/* NVD & Tenable */}
        <Card title="NVD & Tenable CVE Enrichment" subtitle="Authoritative CVSS vectors, KEV checks, and Tenable plugin metadata">
          <div className="space-y-4">
            <div className="space-y-2.5">
              {renderSecretField("NVD API Key (optional — improves pacing from 6.5s to 0.7s)", "NVD_API_KEY")}
              {renderTestButton("nvd")}
            </div>
            <div className="space-y-3 border-t border-slate-800/80 pt-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {renderSecretField("Tenable Access Key", "TENABLE_ACCESS_KEY")}
                {renderSecretField("Tenable Secret Key", "TENABLE_SECRET_KEY")}
                <div className="sm:col-span-2">
                  <label className="text-xs font-medium text-slate-300">Tenable Base URL</label>
                  <input
                    type="text"
                    value={settings.tenable.base_url}
                    onChange={(e) =>
                      setSettings({ ...settings, tenable: { ...settings.tenable, base_url: e.target.value } })
                    }
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
              {renderTestButton("tenable")}
            </div>
          </div>
        </Card>

        {/* OpenAI & Scan/Dedup Parameters */}
        <Card title="OpenAI Fallback & Engine Tuning" subtitle="Deduplication thresholds, scan lookback window, and approval policy">
          <div className="space-y-4">
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {renderSecretField("OpenAI API Key (optional)", "OPENAI_API_KEY")}
                <div>
                  <label className="text-xs font-medium text-slate-300">OpenAI Model</label>
                  <input
                    type="text"
                    value={settings.openai.model}
                    onChange={(e) =>
                      setSettings({ ...settings, openai: { ...settings.openai, model: e.target.value } })
                    }
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={settings.openai.enabled}
                  onChange={(e) =>
                    setSettings({ ...settings, openai: { ...settings.openai, enabled: e.target.checked } })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Enable OpenAI Optional Fallback
              </label>
              {renderTestButton("openai")}
            </div>

            <div className="grid grid-cols-2 gap-3 border-t border-slate-800/80 pt-3 text-xs">
              <div>
                <label className="font-medium text-slate-300">Default Window (hours)</label>
                <input
                  type="number"
                  min={1}
                  max={720}
                  value={settings.time_window_hours}
                  onChange={(e) =>
                    setSettings({ ...settings, time_window_hours: Number(e.target.value) || 24 })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="font-medium text-slate-300">Pending Lookback (days)</label>
                <input
                  type="number"
                  min={1}
                  max={30}
                  value={settings.deduplication.pending_days}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      deduplication: { ...settings.deduplication, pending_days: Number(e.target.value) || 7 },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="font-medium text-slate-300">Same-Event LLM Threshold</label>
                <input
                  type="number"
                  step="0.05"
                  min={0.5}
                  max={1}
                  value={settings.deduplication.same_event_confidence_threshold}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      deduplication: {
                        ...settings.deduplication,
                        same_event_confidence_threshold: Number(e.target.value) || 0.85,
                      },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="font-medium text-slate-300">Min Inventory Word Length</label>
                <input
                  type="number"
                  min={2}
                  max={10}
                  value={settings.matching.min_word_length}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      matching: { ...settings.matching, min_word_length: Number(e.target.value) || 3 },
                    })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <label className="col-span-2 flex cursor-pointer items-center gap-2 pt-1 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(settings.review?.require_approval_for_publication)}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      review: { require_approval_for_publication: e.target.checked },
                    })
                  }
                  className="h-3.5 w-3.5 rounded accent-cyan-500"
                />
                Require explicit analyst approval (tied to source set) before publication
              </label>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
};
