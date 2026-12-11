@echo off
setlocal
cd /d "%~dp0"

echo [1/4] Creating Python virtual environment if needed...
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 (
        echo Failed to create .venv using py -3. 1>&2
        exit /b 1
    )
)

echo [2/4] Installing dependencies...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if exist "requirements-desktop.txt" (
    ".venv\Scripts\python.exe" -m pip install -r requirements-desktop.txt
)

echo [3/4] Creating default config and folders...
if not exist "config.json" (
    copy /Y "config.example.json" "config.json" >nul
)
if not exist "data" mkdir "data"
if not exist "logs" mkdir "logs"
if not exist "reports\daily" mkdir "reports\daily"

echo [4/4] Running offline preflight check...
".venv\Scripts\python.exe" -c "from src.config import Config; from src.diagnostics import run_check; import json; print(json.dumps(run_check(Config(), check_network=False), indent=2))"
echo Setup complete.
exit /b 0
