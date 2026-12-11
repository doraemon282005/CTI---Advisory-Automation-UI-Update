import { useEffect, useState } from "react";
import { api, subscribeToJobEvents } from "../api";
import type { JobState } from "../types";

export const INITIAL_JOB: JobState = {
  job_id: null,
  job_type: null,
  status: "idle",
  stage: "idle",
  current: 0,
  total: 100,
  percent: 0,
  message: "Ready",
  result: null,
  error: null,
  started_at: null,
  finished_at: null,
  logs: [],
};

export function useJob(onTerminalRefresh: () => void, authKey = "") {
  const [job, setJob] = useState<JobState>(INITIAL_JOB);

  useEffect(() => {
    if (!authKey) return;
    let disposed = false;
    api
      .getCurrentJob()
      .then((snap) => {
        if (!disposed && snap) {
          setJob(snap);
        }
      })
      .catch(() => {
        // ignore unauthenticated startup race
      });

    const unsub = subscribeToJobEvents({
      onSnapshot: (snap) => setJob(snap),
      onProgress: (patch) =>
        setJob((prev) => ({
          ...prev,
          ...patch,
          logs: patch.status === "running" && patch.stage === "starting" ? [] : prev.logs,
        })),
      onLog: (entry) =>
        setJob((prev) => ({
          ...prev,
          logs: [...prev.logs.slice(-399), entry],
        })),
      onTerminal: (patch) => {
        setJob((prev) => ({ ...prev, ...patch }));
        onTerminalRefresh();
      },
    });
    return () => {
      disposed = true;
      unsub();
    };
  }, [onTerminalRefresh, authKey]);

  // Multi-node safety net: poll shared DB state while running so progress/errors never freeze
  // even if Nginx routed SSE and POST /run-daily to different backend replicas.
  useEffect(() => {
    if (!authKey || job.status !== "running") return;
    let active = true;
    const timer = window.setInterval(async () => {
      try {
        const snap = await api.getCurrentJob();
        if (!active || !snap) return;
        setJob((prev) => ({
          ...snap,
          logs: (snap.logs && snap.logs.length > 0) ? snap.logs : prev.logs,
        }));
        if (snap.status !== "running") {
          onTerminalRefresh();
        }
      } catch {
        // ignore transient poll error
      }
    }, 1200);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [authKey, job.status, onTerminalRefresh]);

  return { job, setJob };
}
