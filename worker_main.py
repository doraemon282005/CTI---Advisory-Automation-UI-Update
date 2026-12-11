"""Distributed background worker for scheduled scans and advisory generation."""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import truststore

    truststore.inject_into_ssl()
except Exception:
    pass

from app_backend.services import DesktopAppState
from src.pipeline import AdvisoryPipeline

logger = logging.getLogger("cti_worker")
_STOP_REQUESTED = False


def _handle_stop(signum, frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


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


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    parser = argparse.ArgumentParser(description="CTI Advisory Studio synchronized worker.")
    parser.add_argument("--org", default="", help="Run a single scan for the given org_id and exit.")
    parser.add_argument("--hours-back", type=int, default=24)
    parser.add_argument("--daily-hour", type=int, default=int(os.environ.get("CTI_DAILY_HOUR", "5")))
    parser.add_argument("--poll-seconds", type=int, default=60)
    args = parser.parse_args(argv)

    app_data_dir = os.environ.get("CTI_APP_DATA_DIR", "").strip()
    db_url = os.environ.get("CTI_DATABASE_URL", "").strip() or None
    state = DesktopAppState(
        app_data_dir=Path(app_data_dir) if app_data_dir else None,
        db_url=db_url,
    )

    if args.org:
        result = run_org_scan_once(state, args.org, hours_back=args.hours_back)
        print(json.dumps(result, default=str))
        return 0

    last_run_date_by_org: dict[str, str] = {}
    logger.info("Synchronized worker started (daily_hour=%02d:00, backend=%s)", args.daily_hour, "postgresql" if state.sync_db.is_pg else "sqlite")
    while not _STOP_REQUESTED:
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        if now.hour >= args.daily_hour:
            for org in state.auth.list_organizations():
                oid = org["org_id"]
                if last_run_date_by_org.get(oid) == today:
                    continue
                try:
                    res = run_org_scan_once(state, oid, hours_back=args.hours_back)
                    logger.info("Worker scheduled scan org=%s result=%s", oid, res.get("status"))
                    if res.get("status") in {"completed", "skipped_locked", "skipped_unconfigured"}:
                        last_run_date_by_org[oid] = today
                except Exception as exc:
                    logger.exception("Worker failed org=%s: %s", oid, exc)
        time.sleep(max(5, args.poll_seconds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
