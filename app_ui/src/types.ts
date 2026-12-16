export type ViewTab = "overview" | "scan" | "review" | "reports" | "files" | "settings" | "users";

export type CategoryKey = "telecom" | "vendor" | "miscellaneous" | "informational";

export type ReviewDecision = "Selected" | "Rejected" | "Pending" | "Previously Reported";

export type DuplicateCheckValue = "" | "Same Event" | "Keep Separate";

export type UserRole = "admin" | "reviewer" | "viewer";

export interface OrgInfo {
  org_id: string;
  display_name: string;
  is_vil: boolean;
  workspace_dir?: string;
  onboarding_complete?: boolean;
  missing_or_invalid?: string[];
}

export interface UserInfo {
  username: string;
  display_name: string;
  role: UserRole;
  disabled?: boolean;
  must_change_password?: boolean;
  failed_attempts?: number;
  locked?: boolean;
  expires_at?: string;
  active_org_id?: string;
  orgs?: OrgInfo[];
  org_ids?: string[];
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  entity: string;
  summary: string;
}

export interface WorkspaceInfo {
  org_id?: string;
  is_vil?: boolean;
  onboarding_complete?: boolean;
  missing_or_invalid?: string[];
  workspace_dir: string;
  recent_workspaces: string[];
  cache_stats: {
    total_tracked: number;
    by_severity: Record<string, number>;
  };
  relevance_model: {
    trained: boolean;
    selected_count: number;
    rejected_count: number;
    min_required: number;
    status_label: string;
    cv_metrics?: {
      folds?: number;
      accuracy?: number;
      balanced_accuracy?: number;
    };
    trained_at?: string | null;
  };
  counts: {
    inventory: number;
    telecom: number;
    vendor: number;
  };
  providers: {
    inoreader: { configured: boolean };
    gemini: { configured: boolean; mode: "gemini" | "rule_fallback"; model: string };
    nvd: { configured: boolean; pacing_seconds: number };
    tenable: { configured: boolean };
    openai: { configured: boolean; enabled: boolean };
  };
}

export interface FileValidation {
  valid: boolean;
  file_key: string;
  entry_count: number;
  sheets: string[];
  summary: string;
  errors: string[];
}

export interface WorkspaceFileStatus {
  file_key: string;
  filename: string;
  title: string;
  description: string;
  accept_ext: string;
  required_structure: string;
  path: string;
  exists: boolean;
  source: "default" | "custom" | "missing";
  original_filename: string;
  size_bytes: number;
  modified_at: string | null;
  has_default_asset: boolean;
  validation: FileValidation;
}

export interface SourceReference {
  article_id?: string;
  title?: string;
  advisory_heading?: string;
  link?: string;
  source_name?: string;
  published_date?: string;
  advisory_type?: string;
  severity?: string;
  cvss_score?: string | number;
  cve_details?: string;
  impact_summary?: string;
  recommendation?: string;
}

export interface DuplicateCandidate {
  id: string;
  advisory_id: string;
  article_id: string;
  advisory_heading: string;
  source_name: string;
  published_date: string;
  severity: string;
  cve_details: string;
  impact_summary: string;
  links: string[];
  workbook_date: string;
  category: string;
}

export interface EmailDraft {
  team: string;
  template: string;
  subject: string;
  body: string;
}

export interface AdvisoryRecord {
  advisory_id: string;
  article_id: string;
  version?: number;
  category: CategoryKey;
  route: string;
  workbook_path: string;
  workbook_date: string;
  sheet_name: string;
  source_name: string;
  advisory_type: "Actionable" | "Patching" | "Information" | string;
  advisory_heading: string;
  review_decision: ReviewDecision;
  delivery_status: "NEW" | "UPDATE" | "NO CHANGE" | string;
  update_summary: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNASSESSED" | string;
  cvss_score: string;
  published_date: string;
  impact_summary: string;
  report_summary: string;
  recommendation: string;
  matched_app: string;
  matched_app_name: string;
  matched_vendor: string;
  affected_products: string;
  affected_versions: string;
  cve_details: string;
  cve_risk_score: string;
  attack_vector: string;
  av_type: string;
  iocs: string[];
  links: string[];
  model_suggestion: string;
  relevance_score: number | null;
  duplicate_check: DuplicateCheckValue;
  duplicate_note: string;
  duplicate_candidate_ids: string[];
  duplicate_candidates: DuplicateCandidate[];
  member_article_ids: string[];
  initial_triage: string;
  triage_note: string;
  summary_conflicts: string;
  source_references: SourceReference[];
  report_sheet: string;
  detailed_report_path: string;
  detailed_report_exists: boolean;
  pdf_report_path?: string;
  pdf_report_exists?: boolean;
  recipient_teams?: string[];
  recipient_team_reasons?: Record<string, string[]>;
  email_content?: Record<string, EmailDraft>;
  approved_source_hash?: string;
  approved_by?: string;
  approved_at?: string;
  published_by?: string;
  published_at?: string;
  updated_by?: string;
  updated_at?: string;
  approval_valid?: boolean;
  source_set_hash?: string;
}

export interface DailyAdvisoriesPayload {
  date: string;
  records: AdvisoryRecord[];
  files: { category: string; filename: string; path: string; exists: boolean }[];
  counts: {
    total: number;
    selected: number;
    rejected: number;
    pending: number;
    selected_non_low: number;
    flagged: number;
  };
}

export interface JobLogEntry {
  level: string;
  line: string;
  ts: string;
}

export interface JobState {
  job_id: string | null;
  job_type: "run_daily" | "process_reviewed" | "refresh_reports" | null;
  status: "idle" | "running" | "completed" | "failed" | "cancelled";
  stage: string;
  current: number;
  total: number;
  percent: number;
  message: string;
  result: Record<string, any> | null;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
  logs: JobLogEntry[];
}

export interface SettingsPayload {
  settings: {
    time_window_hours: number;
    inoreader: {
      stream_id: string;
      fetch_full_web: boolean;
      verify_ssl: boolean;
      use_mock_if_missing: boolean;
    };
    gemini: {
      model: string;
      requests_per_minute: number;
      verify_ssl: boolean;
      use_fallback_if_missing: boolean;
    };
    openai: {
      model: string;
      enabled: boolean;
    };
    tenable: {
      base_url: string;
    };
    matching: {
      case_sensitive: boolean;
      min_word_length: number;
    };
    deduplication: {
      pending_days: number;
      same_event_confidence_threshold: number;
      candidate_similarity_threshold: number;
    };
    review?: {
      require_approval_for_publication: boolean;
    };
  };
  secrets: Record<string, { configured: boolean; masked: string }>;
}

export interface ProviderTestResult {
  ok: boolean;
  provider: string;
  latency_ms: number;
  message: string;
}

export interface ReportsForDatePayload {
  date: string;
  day_dir: string;
  word_dir: string;
  pdf_dir?: string;
  daily_workbooks: { category: string; name: string; path: string; size_bytes: number }[];
  word_reports: { name: string; path: string; size_bytes: number }[];
  pdf_reports?: { name: string; path: string; size_bytes: number }[];
  masters: { category: string; name: string; path: string; size_bytes: number }[];
}
