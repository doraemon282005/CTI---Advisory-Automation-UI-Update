# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for CTI Advisory Studio (--onedir Windows build)."""

import importlib.util
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).resolve().parent

PREDEFINED_ASSETS = [
    "Advisory Formats.xlsx",
    "Detailed Advisory Report Format.docx",
    "inventory.xlsx",
    "Global Telecom List.xlsx",
    "Vendor List.xlsx",
    "Team Mapping.xlsx",
]

datas = []
for asset_name in PREDEFINED_ASSETS:
    asset_path = ROOT / asset_name
    if not asset_path.exists():
        raise FileNotFoundError(f"Required predefined template/watchlist missing: {asset_path}")
    datas.append((str(asset_path), "defaults"))

ui_dist = ROOT / "app_ui" / "dist"
if not ui_dist.is_dir():
    raise FileNotFoundError(f"Compiled frontend not found at {ui_dist}. Run 'npm run build' in app_ui/ first.")
datas.append((str(ui_dist), "app_ui/dist"))

# Include package data needed by python-docx and pywebview
datas += collect_data_files("docx")
datas += collect_data_files("webview")

hiddenimports = (
    collect_submodules("uvicorn")
    + collect_submodules("keyring")
    + [
        "keyring.backends.Windows",
        "win32ctypes",
        "win32ctypes.core",
        "win32ctypes.pywin32",
        "clr_loader",
        "pythonnet",
        "webview.platforms.edgechromium",
        "webview.platforms.winforms",
        "multipart",
        "python_multipart",
        "src",
        "src.pipeline",
        "src.rust_bridge",
        "src.workspace_manager",
        "src.workspace_validator",
        "app_backend",
        "app_backend.server",
        "app_backend.job_runner",
        "app_backend.secrets_store",
    ]
)

binaries = []
if importlib.util.find_spec("cti_core") is not None:
    hiddenimports.append("cti_core")
    binaries += collect_dynamic_libs("cti_core")

a = Analysis(
    [str(ROOT / "desktop" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "pytest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CTI Advisory Studio",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="CTI Advisory Studio",
)
