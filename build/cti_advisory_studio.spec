# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for CTI Advisory Studio.

Defaults to a single-click standalone executable (``--onefile``: ``dist/CTI Advisory Studio.exe``).
Set environment variable ``CTI_BUILD_ONEDIR=1`` to produce a ``--onedir`` folder for Inno Setup.
"""

import importlib.util
import os
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
BUILD_ONEDIR = os.environ.get("CTI_BUILD_ONEDIR", "0").strip().lower() in {"1", "true", "yes"}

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

for pkg in ("docx", "webview", "certifi", "truststore", "reportlab"):
    if importlib.util.find_spec(pkg) is not None:
        datas += collect_data_files(pkg)

hiddenimports = (
    collect_submodules("uvicorn")
    + collect_submodules("keyring")
    + collect_submodules("src")
    + collect_submodules("app_backend")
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
        "fastapi",
        "starlette",
        "pydantic",
        "httpx",
        "truststore",
    ]
)

for pkg in ("reportlab", "cryptography", "psycopg", "openpyxl", "docx", "lxml"):
    if importlib.util.find_spec(pkg) is not None:
        hiddenimports += collect_submodules(pkg)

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

if BUILD_ONEDIR:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="CTI Advisory Studio",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
        disable_windowed_traceback=False,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name="CTI Advisory Studio",
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="CTI Advisory Studio",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,
        disable_windowed_traceback=False,
    )
