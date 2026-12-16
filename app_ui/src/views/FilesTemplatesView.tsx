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
import { Badge, Button, cn } from "../components/ui";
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
    <div className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 lg:px-6">
      <div className="rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg">
        <h2 className="text-base font-semibold text-slate-100">Organization Files & Report Templates</h2>
        <p className="mt-1 text-xs text-slate-400">
          Workspaces maintain strict per-org isolation. Upload schema-validated asset inventories, watchlists, team
          mappings, and Office templates, or restore bundled defaults where available.
        </p>
      </div>

      {banner && (
        <div
          className={cn(
            "flex items-center gap-2 rounded-xl border px-4 py-3 text-xs font-medium",
            banner.type === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/10 text-rose-200"
          )}
        >
          {banner.type === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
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
              className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-[#111927] p-5 shadow-lg"
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div
                      className={cn(
                        "mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border",
                        isDocx
                          ? "border-sky-500/30 bg-sky-500/15 text-sky-300"
                          : "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                      )}
                    >
                      {isDocx ? <FileText className="h-5 w-5" /> : <FileSpreadsheet className="h-5 w-5" />}
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">{item.title}</h3>
                      <div className="font-mono text-[11px] text-slate-400">{item.filename}</div>
                    </div>
                  </div>
                  <Badge
                    label={
                      item.source === "default"
                        ? "Predefined Default"
                        : item.source === "custom"
                        ? "Custom Uploaded"
                        : "Missing"
                    }
                    tone={item.source === "default" ? "neutral" : item.source === "custom" ? "accent" : "danger"}
                  />
                </div>

                <p className="mt-3 text-xs text-slate-400">{item.description}</p>

                <div
                  className={cn(
                    "mt-3 rounded-lg border px-3.5 py-2.5 text-xs",
                    valid
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                      : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                  )}
                >
                  <div className="flex items-center justify-between font-semibold">
                    <span>{valid ? "Schema Valid" : "Validation Error"}</span>
                    <span className="font-mono text-[11px]">{formatBytes(item.size_bytes)}</span>
                  </div>
                  <div className="mt-0.5 text-slate-300">{item.validation.summary}</div>
                  {item.validation.errors.length > 0 && (
                    <div className="mt-1 text-[11px] text-rose-300">{item.validation.errors.join("; ")}</div>
                  )}
                </div>

                <div className="mt-2.5 text-[11px] text-slate-500">
                  Expected: <span className="text-slate-400">{item.required_structure}</span>
                  {item.modified_at ? ` · Updated ${item.modified_at.replace("T", " ")}` : ""}
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-3.5">
                <input
                  ref={(el) => {
                    inputRefs.current[item.file_key] = el;
                  }}
                  type="file"
                  accept={item.accept_ext}
                  onChange={(e) => handleUpload(item.file_key, e.target.files?.[0])}
                  className="hidden"
                />
                <Button
                  size="xs"
                  variant="primary"
                  onClick={() => inputRefs.current[item.file_key]?.click()}
                  disabled={isBusy}
                >
                  <Upload className="h-3.5 w-3.5" />
                  {isBusy ? "Processing..." : "Upload Replacement"}
                </Button>

                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => api.openPath(item.path)}
                  disabled={!item.exists || isBusy}
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Open in {isDocx ? "Word" : "Excel"}
                </Button>

                <a
                  href={api.downloadFileUrl(item.file_key)}
                  download={item.filename}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#162032] px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:bg-slate-800"
                >
                  <Download className="h-3.5 w-3.5" /> Download Copy
                </a>

                {item.has_default_asset && item.source !== "default" && (
                  <Button
                    size="xs"
                    variant="warn"
                    onClick={() => handleReset(item.file_key)}
                    disabled={isBusy}
                  >
                    <RotateCcw className="h-3.5 w-3.5" /> Restore Default
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
