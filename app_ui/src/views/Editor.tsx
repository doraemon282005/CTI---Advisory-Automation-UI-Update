import React, { useEffect, useState } from "react";
import { CheckCircle2, Save } from "lucide-react";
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
    <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/70 p-4 text-xs">
      <div className="flex items-center justify-between">
        <span className="font-bold uppercase tracking-wide text-slate-700">Structured Editor</span>
        <div className="flex items-center gap-2">
          {dirty && <span className="font-semibold text-amber-700">Unsaved changes</span>}
          {onApprove && (
            <button
              type="button"
              onClick={onApprove}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-semibold ${
                record.approval_valid
                  ? "bg-emerald-100 text-emerald-800"
                  : "bg-navy-800 text-white hover:bg-navy-700"
              }`}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              {record.approval_valid ? "Approved" : "Approve for Publication"}
            </button>
          )}
          <button
            type="button"
            onClick={handleApply}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-100"
          >
            <Save className="h-3.5 w-3.5" /> Stage Edits
          </button>
        </div>
      </div>

      {error && <div className="rounded bg-rose-50 px-3 py-1.5 text-rose-700">{error}</div>}

      <div>
        <label className="font-semibold text-slate-600">Heading</label>
        <input
          type="text"
          value={heading}
          onChange={(e) => { setHeading(e.target.value); setDirty(true); }}
          className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label className="font-semibold text-slate-600">CVEs (comma-separated)</label>
          <input
            type="text"
            value={cves}
            onChange={(e) => { setCves(e.target.value); setDirty(true); }}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
        </div>
        <div>
          <label className="font-semibold text-slate-600">CVSS Score (0–10)</label>
          <input
            type="text"
            value={cvss}
            onChange={(e) => { setCvss(e.target.value); setDirty(true); }}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
        </div>
        <div>
          <label className="font-semibold text-slate-600">Affected Products</label>
          <input
            type="text"
            value={products}
            onChange={(e) => { setProducts(e.target.value); setDirty(true); }}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="font-semibold text-slate-600">Affected Versions</label>
          <input
            type="text"
            value={versions}
            onChange={(e) => { setVersions(e.target.value); setDirty(true); }}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
          />
        </div>
      </div>

      <div>
        <label className="font-semibold text-slate-600">Security Impact / Summary</label>
        <textarea
          rows={3}
          value={impact}
          onChange={(e) => { setImpact(e.target.value); setDirty(true); }}
          className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
        />
      </div>

      <div>
        <label className="font-semibold text-slate-600">Recommendation</label>
        <textarea
          rows={2}
          value={recommendation}
          onChange={(e) => { setRecommendation(e.target.value); setDirty(true); }}
          className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
        />
      </div>

      <div>
        <label className="font-semibold text-slate-600">Reference Links (one per line)</label>
        <textarea
          rows={2}
          value={links}
          onChange={(e) => { setLinks(e.target.value); setDirty(true); }}
          className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px]"
        />
      </div>
    </div>
  );
};
export default AdvisoryEditorPanel;
