import type {
  AdvisoryRecord,
  AuditEntry,
  DailyAdvisoriesPayload,
  JobLogEntry,
  JobState,
  OrgInfo,
  ProviderTestResult,
  ReportsForDatePayload,
  SettingsPayload,
  UserInfo,
  WorkspaceFileStatus,
  WorkspaceInfo,
} from "./types";

declare global {
  interface Window {
    __CTI_APP_TOKEN__?: string;
  }
}

const SESSION_KEY = "cti_studio_session_token";

export function getAppToken(): string {
  return window.__CTI_APP_TOKEN__ || "";
}

export function getSessionToken(): string {
  try {
    return sessionStorage.getItem(SESSION_KEY) || "";
  } catch {
    return "";
  }
}

export function setSessionToken(token: string | null): void {
  try {
    if (token) {
      sessionStorage.setItem(SESSION_KEY, token);
    } else {
      sessionStorage.removeItem(SESSION_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

function getCsrfToken(): string {
  const m = document.cookie.match(/(?:^|;\s*)cti_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {});
  const token = getAppToken();
  if (token) {
    headers.set("X-App-Token", token);
  }
  const session = getSessionToken();
  if (session) {
    headers.set("Authorization", `Bearer ${session}`);
  }
  const method = String(init.method || "GET").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, { credentials: "same-origin", ...init, headers });
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    const raw = await resp.text();
    if (raw) {
      try {
        const payload = JSON.parse(raw);
        if (typeof payload.detail === "string") {
          msg = payload.detail;
        } else if (payload.detail?.message) {
          msg = payload.detail.message;
        } else if (payload.message) {
          msg = payload.message;
        } else {
          msg = JSON.stringify(payload.detail || payload);
        }
      } catch {
        msg = raw.slice(0, 300);
      }
    }
    const err = new Error(msg) as Error & { status?: number };
    err.status = resp.status;
    throw err;
  }
  return resp.json() as Promise<T>;
}

export const api = {
  // Auth
  login: async (username: string, password: string) => {
    const res = await request<{ token: string; expires_at: string; active_org_id: string; orgs: OrgInfo[]; user: UserInfo }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    setSessionToken(res.token);
    return res;
  },
  logout: async () => {
    try {
      await request<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
    } finally {
      setSessionToken(null);
    }
  },
  logoutAll: async () => {
    try {
      await request<{ ok: boolean }>("/api/auth/logout-all", { method: "POST" });
    } finally {
      setSessionToken(null);
    }
  },
  me: () => request<{ user: UserInfo }>("/api/auth/me"),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ ok: boolean }>("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),

  // Organizations
  listOrgs: () => request<{ active_org_id: string; orgs: OrgInfo[] }>("/api/orgs"),
  createOrg: (orgId: string, displayName: string) =>
    request<{ org: OrgInfo }>("/api/orgs", {
      method: "POST",
      body: JSON.stringify({ org_id: orgId, display_name: displayName }),
    }),
  selectOrg: (orgId: string) =>
    request<{ ok: boolean; active_org_id: string; workspace: WorkspaceInfo }>("/api/orgs/select", {
      method: "POST",
      body: JSON.stringify({ org_id: orgId }),
    }),
  setUserOrgs: (username: string, orgIds: string[]) =>
    request<{ username: string; org_ids: string[] }>(`/api/users/${encodeURIComponent(username)}/orgs`, {
      method: "PUT",
      body: JSON.stringify({ org_ids: orgIds }),
    }),

  // Users & Audit
  listUsers: () => request<{ users: UserInfo[] }>("/api/users"),
  createUser: (payload: { username: string; password: string; role: string; display_name?: string }) =>
    request<{ user: UserInfo }>("/api/users", { method: "POST", body: JSON.stringify(payload) }),
  updateUser: (username: string, payload: { role?: string; disabled?: boolean; display_name?: string }) =>
    request<{ user: UserInfo }>(`/api/users/${encodeURIComponent(username)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  resetUserPassword: (username: string, newPassword: string) =>
    request<{ ok: boolean }>(`/api/users/${encodeURIComponent(username)}/reset-password`, {
      method: "POST",
      body: JSON.stringify({ new_password: newPassword }),
    }),
  getAudit: (limit = 100) => request<{ entries: AuditEntry[] }>(`/api/audit?limit=${limit}`),

  // Workspace & Files
  getWorkspace: () => request<WorkspaceInfo>("/api/workspace"),
  selectWorkspace: (workspaceDir: string) =>
    request<WorkspaceInfo>("/api/workspace/select", {
      method: "POST",
      body: JSON.stringify({ workspace_dir: workspaceDir }),
    }),

  getFilesStatus: () =>
    request<{ workspace_dir: string; files: WorkspaceFileStatus[] }>("/api/files/status"),

  uploadFile: (fileKey: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<{ ok: boolean; file: WorkspaceFileStatus }>(`/api/files/upload/${fileKey}`, {
      method: "POST",
      body: form,
    });
  },

  resetDefaultFile: (fileKey: string) =>
    request<{ ok: boolean; file: WorkspaceFileStatus }>(`/api/files/reset-default/${fileKey}`, {
      method: "POST",
    }),

  downloadFileUrl: (fileKey: string) => {
    const params = new URLSearchParams();
    const token = getAppToken();
    const session = getSessionToken();
    if (token) params.set("token", token);
    if (session) params.set("session", session);
    const q = params.toString();
    return `/api/files/download/${fileKey}${q ? `?${q}` : ""}`;
  },

  // Settings & Diagnostics
  getSettings: () => request<SettingsPayload>("/api/settings"),

  saveSettings: (settings: SettingsPayload["settings"], secrets: Record<string, string>) =>
    request<{ ok: boolean } & SettingsPayload>("/api/settings", {
      method: "PUT",
      body: JSON.stringify({ settings, secrets }),
    }),

  testConnection: (
    provider: string,
    settings?: SettingsPayload["settings"],
    secrets?: Record<string, string>
  ) =>
    request<ProviderTestResult>(`/api/settings/test-connection/${provider}`, {
      method: "POST",
      body: JSON.stringify({ settings: settings || {}, secrets: secrets || {} }),
    }),

  getDiagnostics: (network = false) => request<Record<string, any>>(`/api/diagnostics?network=${network}`),

  // Jobs & Manual Intake
  getCurrentJob: () => request<JobState>("/api/jobs/current"),

  runDaily: (params: { hours?: number; force: boolean; dry_run_merges: boolean; end_at_now?: boolean }) =>
    request<JobState>("/api/jobs/run-daily", {
      method: "POST",
      body: JSON.stringify(params),
    }),

  processReviewed: (targetDate?: string) =>
    request<JobState>("/api/jobs/process-reviewed", {
      method: "POST",
      body: JSON.stringify({ target_date: targetDate || null }),
    }),

  refreshReports: () =>
    request<JobState>("/api/jobs/refresh-reports", {
      method: "POST",
    }),

  cancelJob: () => request<{ cancelled: boolean }>("/api/jobs/cancel", { method: "POST" }),

  manualIntake: (payload: { url?: string; text?: string; notes?: string; type_override?: string; target_date?: string }) =>
    request<{ ok: boolean; record: AdvisoryRecord }>("/api/manual-intake", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Advisories & Reports
  getAdvisoryDates: () => request<{ dates: string[] }>("/api/advisories/dates"),

  getAdvisories: (date: string) => request<DailyAdvisoriesPayload>(`/api/advisories/${date}`),

  patchAdvisories: (
    date: string,
    updates: Array<{
      advisory_id?: string;
      article_id?: string;
      version?: number;
      review_decision?: string;
      duplicate_check?: string;
      advisory_type?: string;
      severity?: string;
      advisory_heading?: string;
      recommendation?: string;
      impact_summary?: string;
      report_summary?: string;
      affected_products?: string;
      affected_versions?: string;
      cve_details?: string;
      cvss_score?: string | number;
      link?: string;
      published_date?: string;
      recipient_teams?: string[];
      email_content?: Record<string, any>;
    }>
  ) =>
    request<{ save_result: { updated: number; workbooks_saved: string[]; save_warnings: string[] }; data: DailyAdvisoriesPayload }>(
      `/api/advisories/${date}`,
      {
        method: "PATCH",
        body: JSON.stringify({ updates }),
      }
    ),

  approveAdvisory: (date: string, advisoryId: string, version?: number) =>
    request<{ ok: boolean; record: AdvisoryRecord }>(
      `/api/advisories/${encodeURIComponent(date)}/${encodeURIComponent(advisoryId)}/approve`,
      {
        method: "POST",
        body: JSON.stringify(version !== undefined ? { version } : {}),
      }
    ),

  getReports: (date: string) => request<ReportsForDatePayload>(`/api/reports/${date}`),

  downloadReportUrl: (path: string) => {
    const params = new URLSearchParams({ path });
    const token = getAppToken();
    const session = getSessionToken();
    if (token) params.set("token", token);
    if (session) params.set("session", session);
    return `/api/reports/download?${params.toString()}`;
  },

  openPath: (path: string, revealInExplorer = false) =>
    request<{ opened: string }>("/api/os/open-path", {
      method: "POST",
      body: JSON.stringify({ path, reveal_in_explorer: revealInExplorer }),
    }),
};

export function subscribeToJobEvents(handlers: {
  onSnapshot: (state: JobState) => void;
  onProgress: (state: Partial<JobState>) => void;
  onLog: (entry: JobLogEntry) => void;
  onTerminal: (state: Partial<JobState>) => void;
}): () => void {
  // Rely on HttpOnly session cookies instead of leaking tokens in URL query strings.
  const es = new EventSource("/api/jobs/events", { withCredentials: true });

  es.addEventListener("snapshot", (ev) => {
    handlers.onSnapshot(JSON.parse((ev as MessageEvent).data));
  });
  es.addEventListener("status", (ev) => {
    handlers.onProgress(JSON.parse((ev as MessageEvent).data));
  });
  es.addEventListener("progress", (ev) => {
    handlers.onProgress(JSON.parse((ev as MessageEvent).data));
  });
  es.addEventListener("log", (ev) => {
    handlers.onLog(JSON.parse((ev as MessageEvent).data));
  });
  for (const evt of ["completed", "failed", "cancelled"]) {
    es.addEventListener(evt, (ev) => {
      handlers.onTerminal(JSON.parse((ev as MessageEvent).data));
    });
  }

  return () => es.close();
}
