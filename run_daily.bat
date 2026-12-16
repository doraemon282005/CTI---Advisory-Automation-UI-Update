@echo off
setlocal
cd /d "%~dp0"

set "PYTHON=%~dp0.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
    echo Virtual environment not found. Run the setup commands in README.md first. 1>&2
    exit /b 1
)

"%PYTHON%" -m src.pipeline --now %*
exit /b %ERRORLEVEL%
