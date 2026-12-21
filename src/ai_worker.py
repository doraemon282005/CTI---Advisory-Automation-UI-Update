"""Zero-asset isolated AI worker entrypoint (runs in a sandboxed subprocess or container).

This module deliberately imports ONLY ``ai_gateway`` and ``ai_evaluator``. It has NO imports or
filesystem access to ``inventory.xlsx``, watchlists, ``Team Mapping.xlsx``, or local databases.

Usage:
    python -m src.ai_worker                  # single JSON-RPC call over stdin/stdout
    python -m src.ai_worker --http --port 8090
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from .ai_evaluator import SecurityAIEvaluator
from .ai_gateway import AIConfigView


def _real_env_key(name: str) -> str:
    val = str(os.environ.get(name, "") or "").strip()
    if not val or val.lower().startswith(("your_", "change_me", "replace_with", "<")):
        return ""
    return val


def _build_evaluator(cfg_payload: Dict[str, Any]) -> SecurityAIEvaluator:
    g = dict((cfg_payload or {}).get("gemini") or {})
    o = dict((cfg_payload or {}).get("openai") or {})
    if not g.get("api_key"):
        g["api_key"] = _real_env_key("GEMINI_API_KEY")
    if not o.get("api_key"):
        o["api_key"] = _real_env_key("OPENAI_API_KEY")
    allow_openai = bool((cfg_payload or {}).get("allow_openai", False))
    return SecurityAIEvaluator(AIConfigView(gemini=g, openai=o), allow_openai=allow_openai)


def handle_request(req: Dict[str, Any]) -> Dict[str, Any]:
    op = str(req.get("op") or "").strip()
    ev = _build_evaluator(req.get("config") or {})
    payload = req.get("payload") or {}

    if op == "evaluate_advisory":
        res = ev.evaluate_advisory(payload.get("advisory") or {}, "")
        return {"result": res, "stats": ev.stats, "gemini_disabled_reason": ev.gemini_disabled_reason}
    if op == "evaluate_batch":
        items = [(it, "") for it in (payload.get("items") or [])]
        res = ev.evaluate_batch(items, batch_size=payload.get("batch_size"))
        return {"results": res, "stats": ev.stats, "gemini_disabled_reason": ev.gemini_disabled_reason}
    if op == "adjudicate_pair":
        res = ev.adjudicate_duplicate_pair(payload.get("left") or {}, payload.get("right") or {})
        return {"result": res, "stats": ev.stats, "gemini_disabled_reason": ev.gemini_disabled_reason}
    if op == "summarize_merged":
        res = ev.summarize_merged_advisory(payload.get("record") or {})
        return {"result": res, "stats": ev.stats, "gemini_disabled_reason": ev.gemini_disabled_reason}
    if op == "detailed_report":
        res = ev.generate_detailed_advisory_report(payload.get("record") or {})
        return {"result": res, "stats": ev.stats, "gemini_disabled_reason": ev.gemini_disabled_reason}
    raise ValueError("Unsupported AI worker op: %s" % op)


def _serve_http(host: str, port: int) -> None:
    max_body_bytes = 2 * 1024 * 1024
    expected_token = os.environ.get("CTI_AI_GATEWAY_TOKEN", "").strip()
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if not is_loopback and (
        not expected_token or expected_token.lower().startswith(("change_me", "your_", "replace_with"))
    ):
        raise RuntimeError(
            "CTI_AI_GATEWAY_TOKEN must be set to a strong secret when binding AI gateway to non-loopback host %s."
            % host
        )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # pragma: no cover
            return

        def _send_json(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "isolated": True, "has_inventory": False})
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            if not self.path.startswith("/v1/ai/"):
                self._send_json(404, {"error": "not_found"})
                return
            if expected_token:
                import hmac

                got = (self.headers.get("X-AI-Gateway-Token") or "").strip()
                if not hmac.compare_digest(got, expected_token):
                    self._send_json(403, {"error": "forbidden"})
                    return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if length < 0 or length > max_body_bytes:
                self._send_json(413, {"error": "payload_too_large"})
                return
            try:
                req = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(req, dict):
                self._send_json(400, {"error": "expected_json_object"})
                return
            try:
                out = handle_request(req)
                self._send_json(200, out)
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-asset isolated CTI AI worker")
    parser.add_argument("--http", action="store_true", help="Run as an HTTP microservice container")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    if args.http:
        _serve_http(args.host, args.port)
        return 0
    raw = sys.stdin.read()
    req = json.loads(raw)
    out = handle_request(req)
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
