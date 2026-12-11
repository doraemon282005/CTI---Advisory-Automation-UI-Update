import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  GitMerge,
  Mail,
  Split,
  X,
} from "lucide-react";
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

export const AdvisoryDetailDrawer: React.FC<Props> = ({ record, onClose, onApprove, onApplyPatch }) => {
  const [heading, setHeading] = useState("");
  const [advType, setAdvType] = useState("Patching");
  const [severity, setSeverity] = useState("UNASSESSED");
  const [impact, setImpact] = useState("");
  const [recommendation, setRecommendation] = useState("");
  const [selectedTeam, setSelectedTeam] = useState("");
  const [copiedEmail, setCopiedEmail] = useState(false);

  useEffect(() => {
    if (!record) return;
    setHeading(record.advisory_heading || "");
    setAdvType(record.advisory_type || "Patching");
    setSeverity(record.severity || "UNASSESSED");
    setImpact(record.impact_summary || "");
    setRecommendation(record.recommendation || "");
    setSelectedTeam((record.recipient_teams && record.recipient_teams[0]) || "");
  }, [record]);

  if (!record) return null;

  const key = record.advisory_id || record.article_id;

  const commitFieldEdits = () => {
    onApplyPatch(key, {
      advisory_heading: heading,
      advisory_type: advType,
      severity,
      impact_summary: impact,
      recommendation,
    });
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-900/40">
      <div className="flex h-full w-full max-w-3xl flex-col bg-white shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-200 px-6 py-4">
          <div className="pr-4">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="rounded bg-slate-100 px-2 py-0.5 font-semibold uppercase text-slate-700">
                {record.category}
              </span>
              <span className="rounded bg-navy-800/10 px-2 py-0.5 font-semibold text-navy-800">
                {record.delivery_status || "NEW"}
              </span>
              {record.cvss_score && (
                <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-slate-700">
                  CVSS {record.cvss_score}
                </span>
              )}
              {record.initial_triage === "Flagged" && (
                <span className="inline-flex items-center gap-1 rounded bg-amber-100 px-2 py-0.5 font-semibold text-amber-800">
                  <AlertTriangle className="h-3 w-3" /> Flagged
                </span>
              )}
              {record.approved_by && (
                <span className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 font-semibold text-emerald-800">
                  <CheckCircle2 className="h-3 w-3" /> Approved: {record.approved_by} ({record.approved_at})
                </span>
              )}
              {record.published_by && (
                <span className="inline-flex items-center gap-1 rounded bg-sky-100 px-2 py-0.5 font-semibold text-sky-800">
                  <Check className="h-3 w-3" /> Published: {record.published_by} ({record.published_at})
                </span>
              )}
            </div>
            <h2 className="mt-1.5 text-base font-bold text-slate-900">{record.advisory_heading}</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {record.source_name} · {record.published_date || "Date N/A"} · Matched:{" "}
              <span className="font-medium text-slate-700">{record.matched_app || "—"}</span>
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5 text-sm">
          {/* Quick Decision + Inline Classification */}
          <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 sm:grid-cols-3">
            <div>
              <label className="block text-xs font-semibold text-slate-600">Review Decision</label>
              <div className="mt-1.5 flex gap-1">
                {(["Selected", "Rejected", "Pending"] as const).map((dec) => {
                  const active = record.review_decision === dec;
                  const colors =
                    dec === "Selected"
                      ? active
                        ? "bg-emerald-600 text-white border-emerald-600"
                        : "bg-white text-emerald-700 border-emerald-200 hover:bg-emerald-50"
                      : dec === "Rejected"
                      ? active
                        ? "bg-rose-600 text-white border-rose-600"
                        : "bg-white text-rose-700 border-rose-200 hover:bg-rose-50"
                      : active
                      ? "bg-slate-700 text-white border-slate-700"
                      : "bg-white text-slate-700 border-slate-300 hover:bg-slate-100";
                  return (
                    <button
                      key={dec}
                      onClick={() => onApplyPatch(key, { review_decision: dec })}
                      className={`flex-1 rounded-md border px-2 py-1 text-xs font-semibold ${colors}`}
                    >
                      {dec}
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-600">Advisory Type</label>
              <select
                value={advType}
                onChange={(e) => {
                  setAdvType(e.target.value);
                  onApplyPatch(key, { advisory_type: e.target.value });
                }}
                className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium"
              >
                {ADVISORY_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-600">Severity</label>
              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  onApplyPatch(key, { severity: e.target.value });
                }}
                className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium"
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Triage / Model info */}
          {(record.triage_note || record.model_suggestion || record.update_summary) && (
            <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50/70 p-3 text-xs text-amber-900">
              {record.triage_note && (
                <div>
                  <span className="font-semibold">Triage Note:</span> {record.triage_note}
                </div>
              )}
              {record.update_summary && (
                <div>
                  <span className="font-semibold">Update Summary:</span> {record.update_summary}
                </div>
              )}
              {record.model_suggestion && (
                <div>
                  <span className="font-semibold">Relevance Model:</span> {record.model_suggestion}
                  {record.relevance_score !== null ? ` (${record.relevance_score.toFixed(2)})` : ""}
                </div>
              )}
            </div>
          )}

          {/* Duplicate Candidate Side-by-Side Inspection */}
          {(record.duplicate_candidates.length > 0 || record.duplicate_note || record.source_references.length > 1) && (
            <div className="rounded-xl border border-amber-300 bg-amber-50/40 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wide text-amber-900">
                    Duplicate & Cluster Inspection
                  </h3>
                  {record.duplicate_note && (
                    <p className="mt-0.5 text-xs text-amber-800">{record.duplicate_note}</p>
                  )}
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => onApplyPatch(key, { duplicate_check: "Same Event" })}
                    className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-semibold ${
                      record.duplicate_check === "Same Event"
                        ? "border-navy-800 bg-navy-800 text-white"
                        : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                    }`}
                  >
                    <GitMerge className="h-3.5 w-3.5" /> Same Event
                  </button>
                  <button
                    onClick={() => onApplyPatch(key, { duplicate_check: "Keep Separate" })}
                    className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-semibold ${
                      record.duplicate_check === "Keep Separate"
                        ? "border-amber-700 bg-amber-700 text-white"
                        : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                    }`}
                  >
                    <Split className="h-3.5 w-3.5" /> Keep Separate
                  </button>
                  {record.duplicate_check && (
                    <button
                      onClick={() => onApplyPatch(key, { duplicate_check: "" })}
                      className="rounded-md px-2 py-1 text-xs text-slate-500 hover:bg-slate-200/60"
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>

              {record.duplicate_candidates.length > 0 && (
                <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                    <div className="font-bold text-navy-900">Current Advisory</div>
                    <div className="mt-1 font-semibold text-slate-800">{record.advisory_heading}</div>
                    <div className="mt-1 text-slate-500">
                      {record.source_name} · {record.published_date}
                    </div>
                    {record.cve_details && (
                      <div className="mt-1 font-mono text-[11px] text-slate-700">{record.cve_details}</div>
                    )}
                    <p className="mt-2 line-clamp-4 text-slate-600">{record.impact_summary}</p>
                  </div>
                  {record.duplicate_candidates.map((cand) => (
                    <div key={cand.id} className="rounded-lg border border-amber-200 bg-white p-3 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-amber-900">Candidate ({cand.workbook_date || "Ref"})</span>
                        {cand.severity && (
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-semibold">
                            {cand.severity}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-semibold text-slate-800">{cand.advisory_heading}</div>
                      <div className="mt-1 text-slate-500">
                        {cand.source_name} · {cand.published_date}
                      </div>
                      {cand.cve_details && (
                        <div className="mt-1 font-mono text-[11px] text-slate-700">{cand.cve_details}</div>
                      )}
                      <p className="mt-2 line-clamp-4 text-slate-600">{cand.impact_summary}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Editable Heading & Impact & Recommendation */}
          <div className="space-y-3">
            <div>
              <label className="block text-xs font-semibold text-slate-700">Advisory Heading</label>
              <input
                type="text"
                value={heading}
                onChange={(e) => setHeading(e.target.value)}
                onBlur={commitFieldEdits}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-navy-700 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700">Security Impact / Summary</label>
              <textarea
                rows={4}
                value={impact}
                onChange={(e) => setImpact(e.target.value)}
                onBlur={commitFieldEdits}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs leading-relaxed focus:border-navy-700 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700">Recommendation</label>
              <textarea
                rows={3}
                value={recommendation}
                onChange={(e) => setRecommendation(e.target.value)}
                onBlur={commitFieldEdits}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs leading-relaxed focus:border-navy-700 focus:outline-none"
              />
            </div>
          </div>

          {/* Technical Details */}
          <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-200 p-4 text-xs sm:grid-cols-2">
            <div>
              <div className="font-semibold text-slate-700">Affected Products & Versions</div>
              <p className="mt-1 whitespace-pre-wrap text-slate-600">
                {[record.affected_products, record.affected_versions].filter(Boolean).join("\n") || "Not specified"}
              </p>
            </div>
            <div>
              <div className="font-semibold text-slate-700">CVEs & Attack Vector</div>
              <p className="mt-1 font-mono text-slate-700">{record.cve_details || "No CVEs extracted"}</p>
              {record.attack_vector && (
                <p className="mt-1 text-slate-500">
                  {record.av_type ? `${record.av_type} — ` : ""}
                  {record.attack_vector}
                </p>
              )}
            </div>
          </div>

          {/* IOCs */}
          {record.iocs.length > 0 && (
            <div className="rounded-xl border border-slate-200 p-4 text-xs">
              <div className="font-semibold text-slate-700">Indicators of Compromise (IOCs)</div>
              <ul className="mt-1.5 space-y-1 font-mono text-slate-600">
                {record.iocs.map((ioc, idx) => (
                  <li key={idx}>{ioc}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Source Links */}
          <div className="rounded-xl border border-slate-200 p-4 text-xs">
            <div className="font-semibold text-slate-700">Source Links & References</div>
            <div className="mt-2 space-y-1.5">
              {record.links.map((url, idx) => (
                <a
                  key={idx}
                  href={url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 break-all text-navy-700 hover:underline"
                >
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                  {url}
                </a>
              ))}
              {record.source_references.length > 1 && (
                <div className="mt-2 border-t border-slate-100 pt-2">
                  <div className="mb-1 font-semibold text-slate-600">
                    Merged Source References ({record.source_references.length})
                  </div>
                  {record.source_references.map((ref, idx) => (
                    <div key={idx} className="text-slate-600">
                      • <span className="font-medium">{ref.source_name || "Source"}:</span> {ref.title || ref.advisory_heading}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Recipient Teams & Email Preview */}
          {(record.recipient_teams?.length || 0) > 0 && (
            <div className="space-y-3 rounded-xl border border-slate-200 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-slate-700">
                  <Mail className="h-4 w-4 text-navy-700" /> Team Routing & Distribution Email
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {record.recipient_teams?.map((team) => (
                    <button
                      key={team}
                      type="button"
                      onClick={() => setSelectedTeam(team)}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                        selectedTeam === team ? "bg-navy-800 text-white" : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                      }`}
                    >
                      {team}
                    </button>
                  ))}
                </div>
              </div>
              {selectedTeam && record.recipient_team_reasons?.[selectedTeam] && (
                <div className="text-[11px] text-slate-500">
                  Why included: {record.recipient_team_reasons[selectedTeam].join("; ")}
                </div>
              )}
              {selectedTeam && record.email_content?.[selectedTeam] && (
                <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-slate-800">{record.email_content[selectedTeam].subject}</div>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(
                          `Subject: ${record.email_content![selectedTeam].subject}\n\n${record.email_content![selectedTeam].body}`
                        );
                        setCopiedEmail(true);
                        setTimeout(() => setCopiedEmail(false), 2000);
                      }}
                      className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium hover:bg-slate-100"
                    >
                      <Copy className="h-3 w-3" /> {copiedEmail ? "Copied" : "Copy Email"}
                    </button>
                  </div>
                  <pre className="whitespace-pre-wrap font-sans text-[11px] text-slate-700">
                    {record.email_content[selectedTeam].body}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* Structured Editor + Source-Set Approval */}
          <AdvisoryEditorPanel
            record={record}
            onSave={(patch) => onApplyPatch(key, patch)}
            onApprove={onApprove ? () => onApprove(record) : undefined}
          />
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-6 py-3">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <span>ID: {record.advisory_id || record.article_id}</span>
            {record.approval_valid && (
              <span className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800">
                <CheckCircle2 className="h-3 w-3" /> Approved ({record.approved_by || "analyst"})
              </span>
            )}
          </div>
          <button
            onClick={() => {
              commitFieldEdits();
              onClose();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-navy-800 px-4 py-1.5 text-xs font-semibold text-white hover:bg-navy-700"
          >
            <Check className="h-3.5 w-3.5" /> Apply & Close
          </button>
        </div>
      </div>
    </div>
  );
};
