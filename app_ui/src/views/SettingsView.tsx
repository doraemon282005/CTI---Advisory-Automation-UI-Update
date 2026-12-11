import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Eye, EyeOff, Loader2, PlugZap, Save, XCircle } from "lucide-react";
import { api } from "../api";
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
        text: "Settings saved (non-secret options in workspace config.json; API keys in Windows Credential Manager).",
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
        <div className="flex items-center justify-between">
          <label className="text-xs font-semibold text-slate-700">{label}</label>
          <span className={`text-[11px] ${info?.configured ? "text-emerald-700" : "text-slate-400"}`}>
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
            placeholder={placeholder || (info?.configured ? "Leave blank/masked to keep stored value" : "Enter value...")}
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 pr-9 text-xs focus:border-navy-700 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setRevealed((p) => ({ ...p, [key]: !p[key] }))}
            className="absolute right-2 top-1.5 text-slate-400 hover:text-slate-700"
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
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => handleTest(provider)}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5 text-navy-700" />}
          Test Connection
        </button>
        {res && (
          <span
            className={`inline-flex items-center gap-1.5 text-xs font-medium ${
              res.ok ? "text-emerald-700" : "text-rose-700"
            }`}
          >
            {res.ok ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
            {res.message}
            {res.latency_ms > 0 ? ` (${res.latency_ms} ms)` : ""}
          </span>
        )}
      </div>
    );
  };

  if (!settings) {
    return (
      <div className="flex items-center justify-center py-20 text-sm text-slate-500">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading settings...
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-5 py-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold text-navy-900">API Keys & Pipeline Settings</h2>
          <p className="mt-1 text-sm text-slate-600">
            Secrets are stored securely in Windows Credential Manager per workspace profile and never written to
            config.json.
          </p>
        </div>
        <button
          onClick={handleSave}
          disabled={saving}
          className="inline-flex items-center gap-2 rounded-xl bg-navy-800 px-5 py-2.5 text-xs font-bold text-white shadow-sm hover:bg-navy-700 disabled:opacity-50"
        >
          <Save className="h-4 w-4" />
          {saving ? "Saving..." : "Save Settings"}
        </button>
      </div>

      {notice && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-medium ${
            notice.type === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {notice.text}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Inoreader */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-navy-900">Inoreader Feed Source (Required for Live Scans)</h3>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {renderSecretField("App ID", "INOREADER_APP_ID")}
            {renderSecretField("App Key", "INOREADER_APP_KEY")}
            {renderSecretField("Bearer / Auth Token (optional if Email+Password set)", "INOREADER_TOKEN")}
            {renderSecretField("Account Email", "INOREADER_EMAIL")}
            {renderSecretField("Account Password", "INOREADER_PASSWORD")}
            <div>
              <label className="text-xs font-semibold text-slate-700">Stream ID</label>
              <input
                type="text"
                value={settings.inoreader.stream_id}
                onChange={(e) =>
                  setSettings({ ...settings, inoreader: { ...settings.inoreader, stream_id: e.target.value } })
                }
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-4 text-xs">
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
              />
              Verify TLS Certificates
            </label>
          </div>
          {renderTestButton("inoreader")}
        </section>

        {/* Gemini */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-bold text-navy-900">Google Gemini AI Triage & Translation</h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">{renderSecretField("Gemini API Key", "GEMINI_API_KEY")}</div>
            <div>
              <label className="text-xs font-semibold text-slate-700">Model Name</label>
              <input
                type="text"
                value={settings.gemini.model}
                onChange={(e) =>
                  setSettings({ ...settings, gemini: { ...settings.gemini, model: e.target.value } })
                }
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="text-xs font-semibold text-slate-700">Requests Per Minute</label>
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
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-4 text-xs">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={settings.gemini.verify_ssl}
                onChange={(e) =>
                  setSettings({ ...settings, gemini: { ...settings.gemini, verify_ssl: e.target.checked } })
                }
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
              />
              Deterministic Rule Fallback if Missing/Error
            </label>
          </div>
          {renderTestButton("gemini")}
        </section>

        {/* NVD & Tenable */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-bold text-navy-900">NVD & Tenable CVE Enrichment</h3>
          <div className="space-y-3">
            {renderSecretField("NVD API Key (optional — improves pacing from 6.5s to 0.7s)", "NVD_API_KEY")}
            {renderTestButton("nvd")}
          </div>
          <div className="border-t border-slate-100 pt-3 space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {renderSecretField("Tenable Access Key", "TENABLE_ACCESS_KEY")}
              {renderSecretField("Tenable Secret Key", "TENABLE_SECRET_KEY")}
              <div className="sm:col-span-2">
                <label className="text-xs font-semibold text-slate-700">Tenable Base URL</label>
                <input
                  type="text"
                  value={settings.tenable.base_url}
                  onChange={(e) =>
                    setSettings({ ...settings, tenable: { ...settings.tenable, base_url: e.target.value } })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                />
              </div>
            </div>
            {renderTestButton("tenable")}
          </div>
        </section>

        {/* OpenAI & Scan/Dedup Parameters */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-bold text-navy-900">OpenAI Fallback & Scan / Deduplication Tuning</h3>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {renderSecretField("OpenAI API Key (optional)", "OPENAI_API_KEY")}
              <div>
                <label className="text-xs font-semibold text-slate-700">OpenAI Model</label>
                <input
                  type="text"
                  value={settings.openai.model}
                  onChange={(e) =>
                    setSettings({ ...settings, openai: { ...settings.openai, model: e.target.value } })
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                />
              </div>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={settings.openai.enabled}
                onChange={(e) =>
                  setSettings({ ...settings, openai: { ...settings.openai, enabled: e.target.checked } })
                }
              />
              Enable OpenAI Optional Fallback
            </label>
            {renderTestButton("openai")}
          </div>

          <div className="border-t border-slate-100 pt-3 grid grid-cols-2 gap-3 text-xs">
            <div>
              <label className="font-semibold text-slate-700">Default Window (hours)</label>
              <input
                type="number"
                min={1}
                max={720}
                value={settings.time_window_hours}
                onChange={(e) =>
                  setSettings({ ...settings, time_window_hours: Number(e.target.value) || 24 })
                }
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5"
              />
            </div>
            <div>
              <label className="font-semibold text-slate-700">Pending Lookback (days)</label>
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
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5"
              />
            </div>
            <div>
              <label className="font-semibold text-slate-700">Same-Event LLM Threshold</label>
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
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5"
              />
            </div>
            <div>
              <label className="font-semibold text-slate-700">Min Inventory Word Length</label>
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
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5"
              />
            </div>
            <label className="col-span-2 flex cursor-pointer items-center gap-2 pt-1 text-xs">
              <input
                type="checkbox"
                checked={Boolean(settings.review?.require_approval_for_publication)}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    review: { require_approval_for_publication: e.target.checked },
                  })
                }
              />
              Require explicit analyst approval (tied to source set) before publication
            </label>
          </div>
        </section>
      </div>
    </div>
  );
};
