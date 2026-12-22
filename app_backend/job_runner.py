"""Single-flight background job runner with live SSE progress and log streaming."""
from __future__ import annotations

import asyncio
import logging
import os
import queue
import threading
import uuid
from collections import deque
from datetime import datetime
from typing import Any, Callable, Deque, Dict, List, Optional

from src.pipeline import PipelineCancelled


class JobAlreadyRunningError(RuntimeError):
    """Raised when attempting to start a job while another job is still running."""


class _LogCaptureHandler(logging.Handler):
    def __init__(self, emit_fn: Callable[[str, str], None]):
        super().__init__(level=logging.INFO)
        self.emit_fn = emit_fn
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            self.emit_fn(record.levelname, msg)
        except Exception:
            pass


class JobRunner:
    """Thread-safe single-flight runner for long-running pipeline jobs (supports distributed DB locks)."""

    def __init__(self, max_logs: int = 400, org_id: str = "vil", sync_db=None):
        self._lock = threading.RLock()
        self.org_id = str(org_id or "vil")
        self.sync_db = sync_db
        self._active_thread: Optional[threading.Thread] = None
        self._cancel_event: Optional[threading.Event] = None
        self._subscribers: List[queue.Queue] = []
        self._logs: Deque[Dict[str, str]] = deque(maxlen=max_logs)
        self._state: Dict[str, Any] = {
            "job_id": None,
            "org_id": self.org_id,
            "job_type": None,
            "status": "idle",
            "stage": "idle",
            "current": 0,
            "total": 100,
            "percent": 0,
            "message": "Ready",
            "result": None,
            "error": None,
            "started_at": None,
            "finished_at": None,
        }

    def _sync_persist(self, snap: Dict[str, Any]) -> None:
        if self.sync_db is not None and snap.get("job_id"):
            try:
                payload = dict(snap)
                payload["org_id"] = self.org_id
                with self._lock:
                    payload["logs"] = list(self._logs)
                self.sync_db.upsert_job_state(payload)
            except Exception:
                pass

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            local_status = self._state.get("status")
            snapshot = dict(self._state)
            snapshot["logs"] = list(self._logs)
        if self.sync_db is not None and local_status != "running":
            remote = self.sync_db.get_latest_org_job(self.org_id)
            if remote is not None:
                return remote
        return snapshot

    def is_running(self) -> bool:
        with self._lock:
            if self._state["status"] == "running":
                return True
        if self.sync_db is not None:
            remote = self.sync_db.get_latest_org_job(self.org_id)
            return bool(remote and remote.get("status") == "running")
        return False

    def _broadcast(self, event_type: str, data: Dict[str, Any]) -> None:
        payload = {"event": event_type, "data": data}
        with self._lock:
            dead = []
            for q in self._subscribers:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                if q in self._subscribers:
                    self._subscribers.remove(q)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def start_job(
        self,
        job_type: str,
        target_fn: Callable[[Callable[[str, int, int, str], None], threading.Event], Any],
        *,
        sync_execution: Optional[bool] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if self._state["status"] == "running":
                raise JobAlreadyRunningError(
                    "Job '%s' (%s) is already running." % (self._state["job_type"], self._state["job_id"])
                )
            job_id = uuid.uuid4().hex[:12]
            if self.sync_db is not None and not self.sync_db.try_acquire_org_lock(self.org_id, job_id):
                raise JobAlreadyRunningError("Another worker holds an active lock for org '%s'." % self.org_id)
            cancel_event = threading.Event()
            self._cancel_event = cancel_event
            self._logs.clear()
            self._state = {
                "job_id": job_id,
                "org_id": self.org_id,
                "job_type": job_type,
                "status": "running",
                "stage": "starting",
                "current": 0,
                "total": 100,
                "percent": 0,
                "message": "Starting %s..." % job_type,
                "result": None,
                "error": None,
                "started_at": datetime.now().isoformat(timespec="seconds"),
                "finished_at": None,
            }
            snapshot = dict(self._state)

        self._sync_persist(snapshot)
        self._broadcast("status", snapshot)

        def progress_cb(stage: str, current: int, total: int, message: str) -> None:
            if self.sync_db is not None and self.sync_db.is_job_cancel_requested(job_id):
                cancel_event.set()
            pct = int(round((current / total) * 100)) if total > 0 else 0
            pct = max(0, min(100, pct))
            with self._lock:
                self._state.update({
                    "stage": stage,
                    "current": current,
                    "total": total,
                    "percent": pct,
                    "message": message,
                })
                snap = dict(self._state)
            self._sync_persist(snap)
            self._broadcast("progress", snap)

        def emit_log(level: str, line: str) -> None:
            entry = {"level": level, "line": line, "ts": datetime.now().strftime("%H:%M:%S")}
            with self._lock:
                self._logs.append(entry)
            self._broadcast("log", entry)

        def worker() -> None:
            root_logger = logging.getLogger()
            handler = _LogCaptureHandler(emit_log)
            root_logger.addHandler(handler)
            try:
                result = target_fn(progress_cb, cancel_event)
                with self._lock:
                    self._state.update({
                        "status": "completed",
                        "stage": "complete",
                        "current": 100,
                        "total": 100,
                        "percent": 100,
                        "message": "Completed successfully",
                        "result": result,
                        "error": None,
                        "finished_at": datetime.now().isoformat(timespec="seconds"),
                    })
                    snap = dict(self._state)
                self._broadcast("completed", snap)
                self._sync_persist(snap)
            except PipelineCancelled as exc:
                with self._lock:
                    self._state.update({
                        "status": "cancelled",
                        "message": str(exc) or "Cancelled by user",
                        "error": str(exc),
                        "finished_at": datetime.now().isoformat(timespec="seconds"),
                    })
                    snap = dict(self._state)
                self._broadcast("cancelled", snap)
                self._sync_persist(snap)
            except Exception as exc:
                logging.getLogger("cti_pipeline").exception("Job %s failed: %s", job_type, exc)
                with self._lock:
                    self._state.update({
                        "status": "failed",
                        "message": "Failed: %s" % exc,
                        "error": str(exc),
                        "finished_at": datetime.now().isoformat(timespec="seconds"),
                    })
                    snap = dict(self._state)
                self._broadcast("failed", snap)
                self._sync_persist(snap)
            finally:
                if self.sync_db is not None:
                    self.sync_db.release_org_lock(self.org_id, job_id)
                root_logger.removeHandler(handler)

        run_inline = (
            sync_execution
            if sync_execution is not None
            else (
                os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes")
                or os.environ.get("CTI_SYNC_JOBS", "").strip().lower() in ("1", "true", "yes")
            )
        )
        if run_inline:
            worker()
            return self.get_state()

        thread = threading.Thread(target=worker, name="cti-job-%s" % job_id, daemon=True)
        with self._lock:
            self._active_thread = thread
        thread.start()
        return snapshot

    def cancel(self) -> Dict[str, Any]:
        with self._lock:
            if self._state["status"] != "running" or self._cancel_event is None:
                if self.sync_db is not None and self.sync_db.request_job_cancel(self.org_id):
                    return {"cancelled": True, "remote": True}
                return {"cancelled": False, "status": self._state["status"]}
            self._cancel_event.set()
            self._state["message"] = "Cancellation requested..."
            snap = dict(self._state)
        self._sync_persist(snap)
        self._broadcast("status", snap)
        return {"cancelled": True, "job_id": snap["job_id"]}

    async def sse_stream(self):
        """Async generator yielding Server-Sent Events lines (syncs across API/worker replicas)."""
        import json

        q = self.subscribe()
        try:
            initial = self.get_state()
            last_marker = (
                initial.get("job_id"),
                initial.get("status"),
                initial.get("stage"),
                initial.get("percent"),
                initial.get("message"),
                len(initial.get("logs") or []),
            )
            yield "event: snapshot\ndata: %s\n\n" % json.dumps(initial, default=str)
            idle_ticks = 0
            poll_secs = 1.0 if self.sync_db is not None else 15.0
            while True:
                try:
                    msg = await asyncio.to_thread(q.get, True, poll_secs)
                    idle_ticks = 0
                    data = msg["data"]
                    if isinstance(data, dict) and "status" in data:
                        last_marker = (
                            data.get("job_id"),
                            data.get("status"),
                            data.get("stage"),
                            data.get("percent"),
                            data.get("message"),
                            len(data.get("logs") or []) if "logs" in data else last_marker[5],
                        )
                    yield "event: %s\ndata: %s\n\n" % (msg["event"], json.dumps(data, default=str))
                except queue.Empty:
                    idle_ticks += 1
                    if self.sync_db is not None:
                        remote = self.sync_db.get_latest_org_job(self.org_id)
                        if remote is not None:
                            logs = remote.get("logs") or []
                            marker = (
                                remote.get("job_id"),
                                remote.get("status"),
                                remote.get("stage"),
                                remote.get("percent"),
                                remote.get("message"),
                                len(logs),
                            )
                            if marker != last_marker:
                                prev_len = last_marker[5] if remote.get("job_id") == last_marker[0] else 0
                                for entry in logs[prev_len:]:
                                    yield "event: log\ndata: %s\n\n" % json.dumps(entry, default=str)
                                ev_name = (
                                    str(remote.get("status"))
                                    if remote.get("status") in ("completed", "failed", "cancelled")
                                    else "progress"
                                )
                                yield "event: %s\ndata: %s\n\n" % (ev_name, json.dumps(remote, default=str))
                                last_marker = marker
                                idle_ticks = 0
                                continue
                    if self.sync_db is None or idle_ticks >= 15:
                        idle_ticks = 0
                        yield ": keepalive\n\n"
        finally:
            self.unsubscribe(q)


class OrgJobManager:
    """Manages isolated single-flight ``JobRunner`` instances keyed by ``org_id``."""

    def __init__(self, max_logs: int = 400, sync_db=None):
        self._lock = threading.RLock()
        self._runners: Dict[str, JobRunner] = {}
        self._max_logs = max_logs
        self.sync_db = sync_db

    def get_runner(self, org_id: str) -> JobRunner:
        key = str(org_id or "vil")
        with self._lock:
            runner = self._runners.get(key)
            if runner is None:
                runner = JobRunner(max_logs=self._max_logs, org_id=key, sync_db=self.sync_db)
                self._runners[key] = runner
            return runner

    def any_running(self) -> bool:
        with self._lock:
            return any(r.is_running() for r in self._runners.values())
