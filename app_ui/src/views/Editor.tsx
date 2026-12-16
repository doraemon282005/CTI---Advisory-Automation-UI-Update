import React, { useEffect, useState } from "react";
import { CheckCircle2, Save } from "lucide-react";
import { Button } from "../components/ui";
import type { AdvisoryRecord } from "../types";

interface Props {
  record: AdvisoryRecord;
  onSave: (patch: Record<string, any>) => void;
  onApprove?: () => void;
}

export const AdvisoryEditorPanel: React.FC<Props> = ({ record, onSave, onApprove }) => {
  const [heading, setHeading] = useState(record.advisory_heading || "");
  const [cves, setCves] = useState(record.cve_details || "");
  const [cvss, setCvss] = useState(String(record.cvss_score || ""));
  const [products, setProducts] = useState(record.affected_products || "");
  const [versions, setVersions] = useState(record.affected_versions || "");
  const [impact, setImpact] = useState(record.impact_summary || "");
  const [recommendation, setRecommendation] = useState(record.recommendation || "");
  const [links, setLinks] = useState((record.links || []).join("\n"));
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setHeading(record.advisory_heading || "");
    setCves(record.cve_details || "");
    setCvss(String(record.cvss_score || ""));
    setProducts(record.affected_products || "");
    setVersions(record.affected_versions || "");
    setImpact(record.impact_summary || "");
    setRecommendation(record.recommendation || "");
    setLinks((record.links || []).join("\n"));
    setDirty(false);
    setError(null);
  }, [record]);

  const handleApply = () => {
    const cleanCvss = cvss.replace("(Base)", "").trim();
    if (cleanCvss) {
      const n = Number(cleanCvss);
      if (Number.isNaN(n) || n < 0 || n > 10) {
        setError("CVSS score must be between 0 and 10.");
        return;
      }
    }
    setError(null);
    onSave({
      advisory_heading: heading,
      cve_details: cves,
      cvss_score: cvss,
      affected_products: products,
      affected_versions: versions,
      impact_summary: impact,
      recommendation,
      link: links,
    });
    setDirty(false);
  };

  return (
    <div className="space-y-3.5 rounded-xl border border-slate-800 bg-[#0B111B]/80 p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold uppercase tracking-wider text-slate-300">Structured Editor & Approval</span>
        <div className="flex flex-wrap items-center gap-2">
          {dirty && <span className="font-medium text-amber-300">Unsaved field edits</span>}
          {onApprove && (
            <Button
              type="button"
              size="xs"
              variant={record.approval_valid ? "success" : "primary"}
              onClick={onApprove}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              {record.approval_valid ? "Approved" : "Approve for Publication"}
            </Button>
          )}
          <Button type="button" size="xs" variant="secondary" onClick={handleApply}>
            <Save className="h-3.5 w-3.5" /> Stage Edits
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-rose-200">{error}</div>
      )}

      <div>
        <label className="font-medium text-slate-300">Heading</label>
        <input
          type="text"
          value={heading}
          onChange={(e) => {
            setHeading(e.target.value);
            setDirty(true);
          }}
          className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label className="font-medium text-slate-300">CVEs (comma-separated)</label>
          <input
            type="text"
            value={cves}
            onChange={(e) => {
              setCves(e.target.value);
              setDirty(true);
            }}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="font-medium text-slate-300">CVSS Score (0–10)</label>
          <input
            type="text"
            value={cvss}
            onChange={(e) => {
              setCvss(e.target.value);
              setDirty(true);
            }}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="font-medium text-slate-300">Affected Products</label>
          <input
            type="text"
            value={products}
            onChange={(e) => {
              setProducts(e.target.value);
              setDirty(true);
            }}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="font-medium text-slate-300">Affected Versions</label>
          <input
            type="text"
            value={versions}
            onChange={(e) => {
              setVersions(e.target.value);
              setDirty(true);
            }}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div>
        <label className="font-medium text-slate-300">Security Impact / Summary</label>
        <textarea
          rows={3}
          value={impact}
          onChange={(e) => {
            setImpact(e.target.value);
            setDirty(true);
          }}
          className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
      </div>

      <div>
        <label className="font-medium text-slate-300">Recommendation</label>
        <textarea
          rows={2}
          value={recommendation}
          onChange={(e) => {
            setRecommendation(e.target.value);
            setDirty(true);
          }}
          className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
      </div>

      <div>
        <label className="font-medium text-slate-300">Reference Links (one per line)</label>
        <textarea
          rows={2}
          value={links}
          onChange={(e) => {
            setLinks(e.target.value);
            setDirty(true);
          }}
          className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111927] px-3 py-1.5 font-mono text-[11px] text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
      </div>
    </div>
  );
};
export default AdvisoryEditorPanel;
