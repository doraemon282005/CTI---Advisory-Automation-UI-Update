"""Distributed background worker with persistent schedule state, retries, and alerting."""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo

try:
    import truststore

    truststore.inject_into_ssl()
except Exception as _exc:
    logging.getLogger("cti_worker").debug("truststore unavailable: %s", _exc)

import requests

from app_backend.services import DesktopAppState
from src.db_backend import resolve_database_url
from src.net import validate_safe_url

logger = logging.getLogger("cti_worker")
_STOP_REQUESTED = False

TERMINAL_SKIP_STATUSES = {"completed", "skipped_locked", "skipped_unconfigured"}


def _handle_stop(signum, frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _schedule_now(tz_name: str = "") -> datetime:
    name = (tz_name or os.environ.get("CTI_SCHEDULE_TZ", "")).strip()
    if name:
        try:
            return datetime.now(ZoneInfo(name))
        except Exception as exc:
            logger.warning("Invalid CTI_SCHEDULE_TZ=%r (%s); falling back to local time", name, exc)
    return datetime.now()


def send_alert_webhook(event: str, payload: Dict[str, Any], webhook_url: Optional[str] = None) -> bool:
    """Send a best-effort JSON alert webhook (Slack/Teams/PagerDuty) if configured."""
    url = str(webhook_url if webhook_url is not None else os.environ.get("CTI_ALERT_WEBHOOK_URL", "")).strip()
    if not url:
        return False
    ok, reason = validate_safe_url(url, allow_private=False)
    if not ok:
        logger.warning("Alert webhook blocked by SSRF guard: %s", reason)
        return False
    body = {
        "event": event,
        "service": "cti-advisory-studio-worker",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        **payload,
    }
    try:
        resp = requests.post(url, json=body, timeout=5)
        return 200 <= resp.status_code < 300
    except Exception as exc:
        logger.warning("Alert webhook delivery failed: %s", exc)
        return False


def run_org_scan_once(
    state: DesktopAppState,
    org_id: str,
    hours_back: int = 24,
) -> dict:
    """Acquire the distributed org lock and run a pipeline scan for one organization."""
    state.get_org_workspace(org_id)
    job_id = f"sched-{org_id}-{int(time.time())}"
    owner_node = f"worker:{os.getpid()}"

    if not state.sync_db.try_acquire_org_lock(org_id, job_id, ttl_seconds=3600, owner_node=owner_node):
        return {"status": "skipped_locked", "org_id": org_id}

    pipeline = None
    try:
        pipeline = state.build_pipeline(org_id)
        inor = pipeline.config.data.get("inoreader") or {}
        has_creds = bool(inor.get("token")) or bool(inor.get("email") and inor.get("password"))
        if not has_creds:
            return {"status": "skipped_unconfigured", "org_id": org_id}
        summary = pipeline.run_daily(
            hours=hours_back,
            end_at_now=True,
        )
        return {"status": "completed", "org_id": org_id, "summary": summary}
    finally:
        if pipeline is not None and getattr(pipeline, "cache_db", None) is not None:
            pipeline.cache_db.close()
        state.sync_db.release_org_lock(org_id, job_id)


def run_due_scans_tick(
    state: DesktopAppState,
    *,
    now: Optional[datetime] = None,
    daily_hour: int = 5,
    hours_back: int = 24,
    max_retries: int = 3,
    retry_backoff_seconds: int = 300,
    scan_fn=None,
) -> list[dict]:
    """Execute one scheduler tick using persistent ``worker_runs`` state in ``sync_db``."""
    cur_now = now or _schedule_now()
    if cur_now.hour < daily_hour:
        return []
    today = cur_now.strftime("%Y-%m-%d")
    epoch = time.time()
    runner = scan_fn or run_org_scan_once
    results: list[dict] = []

    for org in state.auth.list_organizations():
        oid = org["org_id"]
        prev = state.sync_db.get_worker_run(oid, today)
        if prev:
            prev_status = str(prev.get("status") or "")
            prev_attempts = int(prev.get("attempts") or 0)
            next_retry = float(prev.get("next_retry_at") or 0.0)
            if prev_status in TERMINAL_SKIP_STATUSES:
                continue
            if prev_status == "failed" and (prev_attempts >= max_retries or epoch < next_retry):
                continue
            attempts = prev_attempts + 1
        else:
            attempts = 1

        started_at = datetime.now().isoformat(timespec="seconds")
        state.sync_db.record_worker_run(
            oid, today, "running", attempts=attempts, started_at=started_at, finished_at=""
        )
        try:
            res = runner(state, oid, hours_back=hours_back)
            status = str(res.get("status") or "completed")
            state.sync_db.record_worker_run(
                oid,
                today,
                status,
                attempts=attempts,
                last_error="",
                next_retry_at=0.0,
                started_at=started_at,
                finished_at=datetime.now().isoformat(timespec="seconds"),
            )
            logger.info("Worker scheduled scan org=%s result=%s attempt=%d", oid, status, attempts)
            results.append(res)
        except Exception as exc:
            backoff = retry_backoff_seconds * (2 ** (attempts - 1))
            next_retry_at = epoch + backoff if attempts < max_retries else 0.0
            state.sync_db.record_worker_run(
                oid,
                today,
                "failed",
                attempts=attempts,
                last_error=str(exc),
                next_retry_at=next_retry_at,
                started_at=started_at,
                finished_at=datetime.now().isoformat(timespec="seconds"),
            )
            logger.exception("Worker failed org=%s attempt=%d/%d: %s", oid, attempts, max_retries, exc)
            send_alert_webhook(
                "worker_scan_failed",
                {
                    "org_id": oid,
                    "run_date": today,
                    "attempt": attempts,
                    "max_retries": max_retries,
                    "error": str(exc)[:300],
                },
            )
            results.append({"status": "failed", "org_id": oid, "error": str(exc), "attempts": attempts})
    return results


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    parser = argparse.ArgumentParser(description="CTI Advisory Studio synchronized worker.")
    parser.add_argument("--org", default="", help="Run a single scan for the given org_id and exit.")
    parser.add_argument("--hours-back", type=int, default=24)
    parser.add_argument("--daily-hour", type=int, default=int(os.environ.get("CTI_DAILY_HOUR", "5")))
    parser.add_argument("--max-retries", type=int, default=int(os.environ.get("CTI_WORKER_MAX_RETRIES", "3")))
    parser.add_argument("--retry-backoff", type=int, default=int(os.environ.get("CTI_WORKER_RETRY_BACKOFF", "300")))
    parser.add_argument("--poll-seconds", type=int, default=60)
    args = parser.parse_args(argv)

    app_data_dir = os.environ.get("CTI_APP_DATA_DIR", "").strip()
    db_url = resolve_database_url() or None
    state = DesktopAppState(
        app_data_dir=Path(app_data_dir) if app_data_dir else None,
        db_url=db_url,
    )

    if args.org:
        result = run_org_scan_once(state, args.org, hours_back=args.hours_back)
        print(json.dumps(result, default=str))
        return 0

    logger.info(
        "Synchronized worker started (daily_hour=%02d:00 tz=%s max_retries=%d backend=%s)",
        args.daily_hour,
        os.environ.get("CTI_SCHEDULE_TZ", "local") or "local",
        args.max_retries,
        "postgresql" if state.sync_db.is_pg else "sqlite",
    )
    while not _STOP_REQUESTED:
        try:
            run_due_scans_tick(
                state,
                daily_hour=args.daily_hour,
                hours_back=args.hours_back,
                max_retries=args.max_retries,
                retry_backoff_seconds=args.retry_backoff,
            )
        except Exception as exc:
            logger.exception("Worker tick failed: %s", exc)
        time.sleep(max(5, args.poll_seconds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
