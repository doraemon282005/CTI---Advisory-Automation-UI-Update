"""Optional Rust extension loader (`cti_core`) with automatic pure-Python fallback.

Controlled by ``CTI_USE_RUST``:
- ``auto`` (default) or unset: use ``cti_core`` if importable, else fall back cleanly to Python.
- ``1`` / ``true`` / ``yes`` / ``on``: require ``cti_core``; raise ``ImportError`` if unavailable.
- ``0`` / ``false`` / ``no`` / ``off``: force pure-Python fallback even if ``cti_core`` is installed.
"""
from __future__ import annotations

import importlib
import os
from typing import Any, Dict, Optional

_DISABLED_VALUES = {"0", "false", "no", "off"}
_REQUIRED_VALUES = {"1", "true", "yes", "on"}


def _mode() -> str:
    return os.environ.get("CTI_USE_RUST", "auto").strip().lower() or "auto"


def get_cti_core() -> Optional[Any]:
    """Return the imported ``cti_core`` module when enabled and importable, else ``None``."""
    mode = _mode()
    if mode in _DISABLED_VALUES:
        return None
    try:
        return importlib.import_module("cti_core")
    except ImportError:
        if mode in _REQUIRED_VALUES:
            raise ImportError(
                "CTI_USE_RUST=1 requested, but Rust extension 'cti_core' is not built/installed. "
                "Build it with: cd rust/cti_core && maturin develop --release"
            )
        return None


def use_rust() -> bool:
    """Return True if the compiled ``cti_core`` Rust backend is active."""
    return get_cti_core() is not None


def rust_status() -> Dict[str, Any]:
    """Return diagnostic information about the optional Rust acceleration layer."""
    mode = _mode()
    mod = None
    error = ""
    try:
        mod = get_cti_core()
    except ImportError as exc:
        error = str(exc)
    return {
        "mode": mode,
        "available": mod is not None,
        "backend": "rust" if mod is not None else "python_fallback",
        "info": mod.rust_backend_info() if mod is not None and hasattr(mod, "rust_backend_info") else "",
        "error": error,
    }
