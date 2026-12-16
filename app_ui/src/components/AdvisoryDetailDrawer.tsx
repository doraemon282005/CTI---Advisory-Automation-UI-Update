import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  GitMerge,
  Mail,
  Shield,
  Sliders,
  Split,
  Terminal,
  X,
} from "lucide-react";
import { Badge, Button, SeverityBadge, cn } from "./ui";
import { AdvisoryEditorPanel } from "../views/Editor";
import type { AdvisoryRecord, DuplicateCheckValue, ReviewDecision } from "../types";

interface Props {
  record: AdvisoryRecord | null;
  onClose: () => void;
  onApprove?: (record: AdvisoryRecord) => Promise<void>;
  onApplyPatch: (
    advisoryKey: string,
    patch: {
      review_decision?: ReviewDecision;
      duplicate_check?: DuplicateCheckValue;
      advisory_type?: string;
      severity?: string;
      advisory_heading?: string;
      recommendation?: string;
      impact_summary?: string;
      [key: string]: any;
    }
  ) => void;
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNASSESSED"];
const ADVISORY_TYPES = ["Actionable", "Patching", "Information"];

type DrawerTab = "triage" | "iocs" | "dedup" | "email" | "editor";

export const AdvisoryDetailDrawer: React.FC<Props> = ({ record, onClose, onApprove, onApplyPatch }) => {
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("triage");
  const [heading, setHeading] = useState("");
  const [advType, setAdvType] = useState("Patching");
  const [severity, setSeverity] = useState("UNASSESSED");
  const [impact, setImpact] = useState("");
  const [recommendation, setRecommendation] = useState("");
  const [selectedTeam, setSelectedTeam] = useState("");
  const [copiedEmail, setCopiedEmail] = useState(false);
  const [copiedIoc, setCopiedIoc] = useState<string | null>(null);

  useEffect(() => {
    if (!record) return;
    setHeading(record.advisory_heading || "");
    setAdvType(record.advisory_type || "Patching");
    setSeverity(record.severity || "UNASSESSED");
    setImpact(record.impact_summary || "");
    setRecommendation(record.recommendation || "");
    setSelectedTeam((record.recipient_teams && record.recipient_teams[0]) || "");
    setDrawerTab("triage");
  }, [record]);

  useEffect(() => {
    if (!record) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [record, onClose]);

  if (!record) return null;

  const key = record.advisory_id || record.article_id;
  const hasDupSection =
    record.duplicate_candidates.length > 0 || Boolean(record.duplicate_note) || record.source_references.length > 1;
  const hasEmails = (record.recipient_teams?.length || 0) > 0;

  const commitFieldEdits = () => {
    onApplyPatch(key, {
      advisory_heading: heading,
      advisory_type: advType,
      severity,
      impact_summary: impact,
      recommendation,
    });
  };

  const copyIoc = (val: string, tag: string) => {
    navigator.clipboard?.writeText(val);
    setCopiedIoc(tag);
    setTimeout(() => setCopiedIoc(null), 1600);
  };

  const tabs: { id: DrawerTab; label: string; badge?: number | string }[] = [
    { id: "triage", label: "Overview & Triage" },
    { id: "iocs", label: "IOCs & Technical", badge: record.iocs.length || undefined },
    { id: "dedup", label: "Dedup & Sources", badge: record.duplicate_candidates.length || record.source_references.length || undefined },
    { id: "email", label: "Team Emails", badge: record.recipient_teams?.length || undefined },
    { id: "editor", label: "Structured Editor" },
  ];

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/75 backdrop-blur-sm">
      <div
        role="dialog"
        aria-label={record.advisory_heading}
        className="animate-slide-in-right flex h-full w-full max-w-4xl flex-col border-l border-slate-800 bg-[#0F1726] text-slate-100 shadow-2xl"
      >
        {/* Header */}
        <div className="border-b border-slate-800 bg-[#0B111B] px-6 py-4">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <SeverityBadge severity={severity} />
                <Badge label={record.category.toUpperCase()} tone="neutral" />
                <Badge label={record.delivery_status || "NEW"} tone={record.delivery_status === "UPDATE" ? "warn" : "info"} />
                {record.cvss_score && <Badge label={`CVSS ${record.cvss_score}`} tone="accent" className="font-mono" />}
                {record.initial_triage === "Flagged" && (
                  <Badge
                    label={
                      <>
                        <AlertTriangle className="h-3 w-3" /> Flagged
                      </>
                    }
                    tone="warn"
                  />
                )}
                {record.approved_by && (
                  <Badge
                    label={
                      <>
                        <CheckCircle2 className="h-3 w-3" /> Approved: {record.approved_by}
                      </>
                    }
                    tone="ok"
                  />
                )}
                {record.published_by && <Badge label={`Published: ${record.published_by}`} tone="purple" />}
                <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                  Rev v{record.version || 1}
                  {record.updated_by ? ` · ${record.updated_by}` : ""}
                </span>
              </div>
              <h2 className="mt-2 text-base font-semibold leading-snug text-slate-100">{record.advisory_heading}</h2>
              <p className="mt-1 text-xs text-slate-400">
                {record.source_name} · {record.published_date || "Date N/A"} · Matched Asset:{" "}
                <span className="font-medium text-cyan-300">{record.matched_app || "—"}</span>
              </p>
            </div>
            <button
              onClick={onClose}
              aria-label="Close drawer"
              className="rounded-lg border border-slate-800 bg-[#111927] p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Drawer Tabs */}
          <div className="mt-4 flex flex-wrap gap-1.5">
            {tabs.map((t) => (
              <button
                key={t.id}
                onClick={() => setDrawerTab(t.id)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition",
                  drawerTab === t.id
                    ? "border-cyan-500/45 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-800 bg-[#111927] text-slate-400 hover:border-slate-700 hover:text-slate-200"
                )}
              >
                <span>{t.label}</span>
                {t.badge !== undefined && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                    {t.badge}
                  </span>
                )}
              </button>
            ))}
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5 text-sm">
          {drawerTab === "triage" && (
            <>
              {/* Quick Decision + Classification Controls */}
              <div className="grid grid-cols-1 gap-3.5 rounded-xl border border-slate-800 bg-[#111927] p-4 sm:grid-cols-3">
                <div>
                  <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Review Decision
                  </label>
                  <div className="mt-1.5 flex gap-1">
                    {(["Selected", "Rejected", "Pending"] as const).map((dec) => {
                      const active = record.review_decision === dec;
                      const colors =
                        dec === "Selected"
                          ? active
                            ? "border-emerald-500 bg-emerald-600 text-white"
                            : "border-emerald-500/30 bg-[#0B111B] text-emerald-300 hover:bg-emerald-500/10"
                          : dec === "Rejected"
                          ? active
                            ? "border-rose-500 bg-rose-600 text-white"
                            : "border-rose-500/30 bg-[#0B111B] text-rose-300 hover:bg-rose-500/10"
                          : active
                          ? "border-slate-500 bg-slate-600 text-white"
                          : "border-slate-700 bg-[#0B111B] text-slate-300 hover:bg-slate-800";
                      return (
                        <button
                          key={dec}
                          onClick={() => onApplyPatch(key, { review_decision: dec })}
                          className={`flex-1 rounded-md border px-2 py-1.5 text-xs font-semibold transition ${colors}`}
                        >
                          {dec}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Advisory Type
                  </label>
                  <select
                    value={advType}
                    onChange={(e) => {
                      setAdvType(e.target.value);
                      onApplyPatch(key, { advisory_type: e.target.value });
                    }}
                    className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#0B111B] px-2.5 py-1.5 text-xs font-medium text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {ADVISORY_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Severity
                  </label>
                  <select
                    value={severity}
                    onChange={(e) => {
                      setSeverity(e.target.value);
                      onApplyPatch(key, { severity: e.target.value });
                    }}
                    className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#0B111B] px-2.5 py-1.5 text-xs font-medium text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {(record.triage_note || record.model_suggestion || record.update_summary) && (
                <div className="space-y-1.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-amber-200">
                  {record.triage_note && (
                    <div>
                      <span className="font-semibold text-amber-100">Triage Note:</span> {record.triage_note}
                    </div>
                  )}
                  {record.update_summary && (
                    <div>
                      <span className="font-semibold text-amber-100">Update Summary:</span> {record.update_summary}
                    </div>
                  )}
                  {record.model_suggestion && (
                    <div>
                      <span className="font-semibold text-amber-100">Relevance Model:</span> {record.model_suggestion}
                      {record.relevance_score !== null ? ` (${record.relevance_score.toFixed(2)})` : ""}
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-3 rounded-xl border border-slate-800 bg-[#111927] p-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-300">Advisory Heading</label>
                  <input
                    type="text"
                    value={heading}
                    onChange={(e) => setHeading(e.target.value)}
                    onBlur={commitFieldEdits}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-300">Security Impact / Summary</label>
                  <textarea
                    rows={4}
                    value={impact}
                    onChange={(e) => setImpact(e.target.value)}
                    onBlur={commitFieldEdits}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs leading-relaxed text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-300">Recommendation</label>
                  <textarea
                    rows={3}
                    value={recommendation}
                    onChange={(e) => setRecommendation(e.target.value)}
                    onBlur={commitFieldEdits}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B111B] px-3 py-2 text-xs leading-relaxed text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            </>
          )}

          {drawerTab === "iocs" && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800 bg-[#111927] p-4 text-xs sm:grid-cols-2">
                <div>
                  <div className="font-semibold text-slate-300">Affected Products & Versions</div>
                  <p className="mt-1.5 whitespace-pre-wrap text-slate-400">
                    {[record.affected_products, record.affected_versions].filter(Boolean).join("\n") || "Not specified"}
                  </p>
                </div>
                <div>
                  <div className="font-semibold text-slate-300">CVEs & Attack Vector</div>
                  <p className="mt-1.5 font-mono text-cyan-300">{record.cve_details || "No CVEs extracted"}</p>
                  {record.cve_risk_score && (
                    <p className="mt-1 font-mono text-[11px] text-slate-400">Risk Score: {record.cve_risk_score}</p>
                  )}
                  {record.attack_vector && (
                    <p className="mt-1 text-slate-400">
                      {record.av_type ? `${record.av_type} — ` : ""}
                      {record.attack_vector}
                    </p>
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#111927] p-4 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    <Terminal className="h-4 w-4 text-cyan-400" />
                    Indicators of Compromise ({record.iocs.length})
                  </div>
                  {record.iocs.length > 0 && (
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => copyIoc(record.iocs.join("\n"), "__all__")}
                    >
                      {copiedIoc === "__all__" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      {copiedIoc === "__all__" ? "Copied All" : "Copy All IOCs"}
                    </Button>
                  )}
                </div>
                {record.iocs.length === 0 ? (
                  <p className="mt-3 text-slate-500">No network or host indicators were extracted for this event.</p>
                ) : (
                  <div className="mt-3 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {record.iocs.map((ioc, idx) => (
                      <div
                        key={idx}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-1.5 font-mono text-[11px] text-slate-200"
                      >
                        <span className="truncate">{ioc}</span>
                        <button
                          type="button"
                          onClick={() => copyIoc(ioc, String(idx))}
                          className="shrink-0 text-slate-400 hover:text-cyan-300"
                          title="Copy IOC"
                        >
                          {copiedIoc === String(idx) ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#111927] p-4 text-xs">
                <div className="font-semibold text-slate-200">Source Links & References</div>
                <div className="mt-2.5 space-y-2">
                  {record.links.length === 0 ? (
                    <p className="text-slate-500">No reference URLs attached.</p>
                  ) : (
                    record.links.map((url, idx) => (
                      <a
                        key={idx}
                        href={url}
                        target="_blank"
                        rel="noreferrer"
                        className="flex items-center gap-2 break-all rounded-lg border border-slate-800/80 bg-[#0B111B] px-3 py-2 text-cyan-300 transition hover:border-cyan-500/40 hover:text-cyan-200"
                      >
                        <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                        {url}
                      </a>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {drawerTab === "dedup" && (
            <div className="space-y-4">
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-200">
                      <Shield className="h-4 w-4" />
                      Duplicate & Cluster Inspection
                    </h3>
                    <p className="mt-0.5 text-xs text-amber-200/80">
                      {record.duplicate_note ||
                        (hasDupSection
                          ? "Review overlapping cluster members or verify event uniqueness."
                          : "No duplicate conflict alerts flagged for this record.")}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="xs"
                      variant={record.duplicate_check === "Same Event" ? "primary" : "secondary"}
                      onClick={() => onApplyPatch(key, { duplicate_check: "Same Event" })}
                    >
                      <GitMerge className="h-3.5 w-3.5" /> Same Event
                    </Button>
                    <Button
                      size="xs"
                      variant={record.duplicate_check === "Keep Separate" ? "warn" : "secondary"}
                      onClick={() => onApplyPatch(key, { duplicate_check: "Keep Separate" })}
                    >
                      <Split className="h-3.5 w-3.5" /> Keep Separate
                    </Button>
                    {record.duplicate_check && (
                      <Button size="xs" variant="ghost" onClick={() => onApplyPatch(key, { duplicate_check: "" })}>
                        Clear
                      </Button>
                    )}
                  </div>
                </div>

                {record.duplicate_candidates.length > 0 && (
                  <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-lg border border-slate-800 bg-[#0B111B] p-3.5 text-xs">
                      <div className="font-semibold text-cyan-300">Current Advisory</div>
                      <div className="mt-1 font-semibold text-slate-100">{record.advisory_heading}</div>
                      <div className="mt-1 text-slate-400">
                        {record.source_name} · {record.published_date}
                      </div>
                      {record.cve_details && (
                        <div className="mt-1 font-mono text-[11px] text-cyan-300">{record.cve_details}</div>
                      )}
                      <p className="mt-2 line-clamp-4 text-slate-400">{record.impact_summary}</p>
                    </div>
                    {record.duplicate_candidates.map((cand) => (
                      <div key={cand.id} className="rounded-lg border border-amber-500/35 bg-[#0B111B] p-3.5 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-amber-200">
                            Candidate ({cand.workbook_date || "Ref"})
                          </span>
                          {cand.severity && <SeverityBadge severity={cand.severity} />}
                        </div>
                        <div className="mt-1 font-semibold text-slate-100">{cand.advisory_heading}</div>
                        <div className="mt-1 text-slate-400">
                          {cand.source_name} · {cand.published_date}
                        </div>
                        {cand.cve_details && (
                          <div className="mt-1 font-mono text-[11px] text-cyan-300">{cand.cve_details}</div>
                        )}
                        <p className="mt-2 line-clamp-4 text-slate-400">{cand.impact_summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {record.source_references.length > 0 && (
                <div className="rounded-xl border border-slate-800 bg-[#111927] p-4 text-xs">
                  <div className="font-semibold text-slate-200">
                    Cluster Source Snapshots ({record.source_references.length})
                  </div>
                  <div className="mt-2.5 space-y-2">
                    {record.source_references.map((ref, idx) => (
                      <div key={idx} className="rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-2 text-slate-300">
                        <span className="font-semibold text-cyan-300">{ref.source_name || "Source"}:</span>{" "}
                        {ref.title || ref.advisory_heading}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {drawerTab === "email" && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-[#111927] p-4 text-xs">
              {!hasEmails ? (
                <p className="text-slate-400">
                  No recipient team email drafts generated for this advisory yet. Run or save review updates first.
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold text-slate-200">
                      <Mail className="h-4 w-4 text-cyan-400" /> Team Routing & Distribution Email
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {record.recipient_teams?.map((team) => (
                        <button
                          key={team}
                          type="button"
                          onClick={() => setSelectedTeam(team)}
                          className={cn(
                            "rounded-md border px-2.5 py-1 text-[11px] font-medium transition",
                            selectedTeam === team
                              ? "border-cyan-500/50 bg-cyan-500/20 text-cyan-200"
                              : "border-slate-700 bg-[#0B111B] text-slate-300 hover:bg-slate-800"
                          )}
                        >
                          {team}
                        </button>
                      ))}
                    </div>
                  </div>
                  {selectedTeam && record.recipient_team_reasons?.[selectedTeam] && (
                    <div className="rounded-lg border border-slate-800 bg-[#0B111B] px-3 py-2 text-[11px] text-slate-400">
                      <strong className="text-slate-300">Why included:</strong>{" "}
                      {record.recipient_team_reasons[selectedTeam].join("; ")}
                    </div>
                  )}
                  {selectedTeam && record.email_content?.[selectedTeam] && (
                    <div className="space-y-2.5 rounded-lg border border-slate-800 bg-[#070B12] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                        <div className="font-semibold text-slate-100">{record.email_content[selectedTeam].subject}</div>
                        <Button
                          type="button"
                          size="xs"
                          variant="secondary"
                          onClick={() => {
                            navigator.clipboard?.writeText(
                              `Subject: ${record.email_content![selectedTeam].subject}\n\n${record.email_content![selectedTeam].body}`
                            );
                            setCopiedEmail(true);
                            setTimeout(() => setCopiedEmail(false), 2000);
                          }}
                        >
                          <Copy className="h-3 w-3" /> {copiedEmail ? "Copied Email" : "Copy Email"}
                        </Button>
                      </div>
                      <pre className="whitespace-pre-wrap font-sans text-xs leading-relaxed text-slate-300">
                        {record.email_content[selectedTeam].body}
                      </pre>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {drawerTab === "editor" && (
            <AdvisoryEditorPanel
              record={record}
              onSave={(patch) => onApplyPatch(key, patch)}
              onApprove={onApprove ? () => onApprove(record) : undefined}
            />
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-[#0B111B] px-6 py-3">
          <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
            <Sliders className="h-3.5 w-3.5 text-slate-500" />
            <span>ID: {record.advisory_id || record.article_id}</span>
            {record.approval_valid && (
              <Badge
                label={
                  <>
                    <CheckCircle2 className="h-3 w-3" /> Approved ({record.approved_by || "analyst"})
                  </>
                }
                tone="ok"
              />
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                commitFieldEdits();
                onClose();
              }}
            >
              <Check className="h-3.5 w-3.5" /> Apply & Close
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
