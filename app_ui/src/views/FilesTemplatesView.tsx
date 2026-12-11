import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileSpreadsheet,
  FileText,
  RotateCcw,
  Upload,
} from "lucide-react";
import { api } from "../api";
import type { WorkspaceFileStatus } from "../types";

interface Props {
  onWorkspaceChanged: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const FilesTemplatesView: React.FC<Props> = ({ onWorkspaceChanged }) => {
  const [files, setFiles] = useState<WorkspaceFileStatus[]>([]);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const inputRefs = useRef<Record<string, HTMLInputElement | null>>({});

  const loadFiles = useCallback(async () => {
    try {
      const res = await api.getFilesStatus();
      setFiles(res.files);
    } catch (e: any) {
      setBanner({ type: "err", text: e?.message || "Failed to load workspace files" });
    }
  }, []);

  useEffect(() => {
    loadFiles();
  }, [loadFiles]);

  const handleUpload = async (fileKey: string, file?: File) => {
    if (!file) return;
    setBusyKey(fileKey);
    setBanner(null);
    try {
      const res = await api.uploadFile(fileKey, file);
      setBanner({
        type: "ok",
        text: `Updated ${res.file.filename} (${res.file.validation.summary})`,
      });
      await loadFiles();
      onWorkspaceChanged();
    } catch (e: any) {
      setBanner({ type: "err", text: e?.message || "Validation failed during upload" });
    } finally {
      setBusyKey(null);
      if (inputRefs.current[fileKey]) {
        inputRefs.current[fileKey]!.value = "";
      }
    }
  };

  const handleReset = async (fileKey: string) => {
    setBusyKey(fileKey);
    setBanner(null);
    try {
      const res = await api.resetDefaultFile(fileKey);
      setBanner({
        type: "ok",
        text: `Restored ${res.file.filename} to the predefined default.`,
      });
      await loadFiles();
      onWorkspaceChanged();
    } catch (e: any) {
      setBanner({ type: "err", text: e?.message || "Failed to restore default file" });
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-5 py-6">
      <div>
        <h2 className="text-lg font-bold text-navy-900">Organization Files & Report Templates</h2>
        <p className="mt-1 text-sm text-slate-600">
          Your workspace starts pre-seeded with working templates and watchlists. Upload organization-specific
          replacements at any time (schema-validated before replacing) or restore the predefined defaults.
        </p>
      </div>

      {banner && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-xs font-medium ${
            banner.type === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {banner.type === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {files.map((item) => {
          const isDocx = item.accept_ext === ".docx";
          const isBusy = busyKey === item.file_key;
          const valid = item.validation.valid;
          return (
            <div
              key={item.file_key}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-sm"
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div
                      className={`mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${
                        isDocx ? "bg-sky-100 text-sky-800" : "bg-emerald-100 text-emerald-800"
                      }`}
                    >
                      {isDocx ? <FileText className="h-5 w-5" /> : <FileSpreadsheet className="h-5 w-5" />}
                    </div>
                    <div>
                      <h3 className="text-sm font-bold text-slate-900">{item.title}</h3>
                      <div className="font-mono text-xs text-slate-500">{item.filename}</div>
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                      item.source === "default"
                        ? "bg-slate-100 text-slate-700"
                        : item.source === "custom"
                        ? "bg-sky-100 text-sky-800"
                        : "bg-rose-100 text-rose-800"
                    }`}
                  >
                    {item.source === "default"
                      ? "Predefined Default"
                      : item.source === "custom"
                      ? "Custom Uploaded"
                      : "Missing"}
                  </span>
                </div>

                <p className="mt-3 text-xs text-slate-600">{item.description}</p>

                <div
                  className={`mt-3 rounded-xl border px-3.5 py-2.5 text-xs ${
                    valid
                      ? "border-emerald-200 bg-emerald-50/70 text-emerald-900"
                      : "border-rose-200 bg-rose-50 text-rose-800"
                  }`}
                >
                  <div className="flex items-center justify-between font-semibold">
                    <span>{valid ? "Schema Valid" : "Validation Error"}</span>
                    <span>{formatBytes(item.size_bytes)}</span>
                  </div>
                  <div className="mt-0.5">{item.validation.summary}</div>
                  {item.validation.errors.length > 0 && (
                    <div className="mt-1 text-[11px]">{item.validation.errors.join("; ")}</div>
                  )}
                </div>

                <div className="mt-2.5 text-[11px] text-slate-500">
                  Expected: {item.required_structure}
                  {item.modified_at ? ` · Updated ${item.modified_at.replace("T", " ")}` : ""}
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3.5">
                <input
                  ref={(el) => {
                    inputRefs.current[item.file_key] = el;
                  }}
                  type="file"
                  accept={item.accept_ext}
                  onChange={(e) => handleUpload(item.file_key, e.target.files?.[0])}
                  className="hidden"
                />
                <button
                  onClick={() => inputRefs.current[item.file_key]?.click()}
                  disabled={isBusy}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-navy-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-navy-700 disabled:opacity-50"
                >
                  <Upload className="h-3.5 w-3.5" />
                  {isBusy ? "Processing..." : "Upload Replacement"}
                </button>

                <button
                  onClick={() => api.openPath(item.path)}
                  disabled={!item.exists || isBusy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Open in {isDocx ? "Word" : "Excel"}
                </button>

                <a
                  href={api.downloadFileUrl(item.file_key)}
                  download={item.filename}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Download className="h-3.5 w-3.5" /> Download Copy
                </a>

                {item.has_default_asset && item.source !== "default" && (
                  <button
                    onClick={() => handleReset(item.file_key)}
                    disabled={isBusy}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" /> Restore Predefined Default
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
