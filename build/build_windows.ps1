<#
.SYNOPSIS
Builds CTI Advisory Studio: React UI -> PyInstaller --onedir -> Inno Setup installer.
#>
param(
    [switch]$SkipNpmInstall,
    [switch]$SkipInstaller,
    [switch]$SkipRust
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$UiDir = Join-Path $RootDir "app_ui"
$RustDir = Join-Path $RootDir "rust\cti_core"
$VenvPython = Join-Path $RootDir ".venv\Scripts\python.exe"
$MaturinExe = Join-Path $RootDir ".venv\Scripts\maturin.exe"
$PyInstallerExe = Join-Path $RootDir ".venv\Scripts\pyinstaller.exe"

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment Python not found at $VenvPython"
}

if (-not $SkipRust -and (Test-Path (Join-Path $RustDir "Cargo.toml"))) {
    $CargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $CargoCmd -and (Test-Path "$env:USERPROFILE\.cargo\bin\cargo.exe")) {
        $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
        $CargoCmd = "$env:USERPROFILE\.cargo\bin\cargo.exe"
    }
    if ($CargoCmd -and (Test-Path $MaturinExe)) {
        Write-Host "==> [0/4] Building Rust PyO3 extension (cti_core) via maturin..." -ForegroundColor Cyan
        Push-Location $RustDir
        try {
            & $MaturinExe develop --release
            if ($LASTEXITCODE -ne 0) { throw "maturin develop --release failed for cti_core" }
        } finally {
            Pop-Location
        }
    } else {
        Write-Host "==> [0/4] cargo/maturin not available; packaging with pure-Python fallback." -ForegroundColor Yellow
    }
}

# Locate Node.js / npm (PATH or local DevTools portable install)
$NpmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $NpmCmd) {
    $PortableNode = Join-Path $env:LOCALAPPDATA "Programs\DevTools\node"
    if (Test-Path (Join-Path $PortableNode "npm.cmd")) {
        $env:PATH = "$PortableNode;$env:PATH"
        $NpmCmd = Join-Path $PortableNode "npm.cmd"
    }
}
if (-not $NpmCmd) {
    throw "npm.cmd not found. Install Node.js LTS or add it to PATH."
}

Write-Host "==> [1/4] Building React + Vite frontend in $UiDir..." -ForegroundColor Cyan
Push-Location $UiDir
try {
    if (-not $SkipNpmInstall -and -not (Test-Path (Join-Path $UiDir "node_modules"))) {
        & $NpmCmd ci
        if ($LASTEXITCODE -ne 0) {
            & $NpmCmd install
            if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
        }
    }
    & $NpmCmd run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
} finally {
    Pop-Location
}

Write-Host "==> [2/4] Cleaning previous PyInstaller dist/build outputs..." -ForegroundColor Cyan
$DistAppDir = Join-Path $RootDir "dist\CTI Advisory Studio"
$BuildWorkDir = Join-Path $RootDir "build\pyinstaller_work"
if (Test-Path $DistAppDir) { Remove-Item -Recurse -Force $DistAppDir }
if (Test-Path $BuildWorkDir) { Remove-Item -Recurse -Force $BuildWorkDir }

Write-Host "==> [3/4] Packaging Windows desktop app with PyInstaller (--onedir)..." -ForegroundColor Cyan
Push-Location $RootDir
try {
    & $PyInstallerExe --noconfirm --clean --workpath $BuildWorkDir --distpath (Join-Path $RootDir "dist") (Join-Path $ScriptDir "cti_advisory_studio.spec")
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }
} finally {
    Pop-Location
}

# Verify personal/runtime files were NOT bundled
$Forbidden = @("config.json", "data", "reports", "logs")
foreach ($item in $Forbidden) {
    $Check1 = Join-Path $DistAppDir $item
    $Check2 = Join-Path $DistAppDir "_internal\$item"
    if ((Test-Path $Check1) -or (Test-Path $Check2)) {
        throw "Forbidden runtime/personal path bundled into dist: $item"
    }
}

if (-not $SkipInstaller) {
    Write-Host "==> [4/4] Building per-user Windows installer with Inno Setup..." -ForegroundColor Cyan
    $Iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $Iscc) {
        $Candidates = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
            "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
            "C:\Program Files\Inno Setup 6\ISCC.exe"
        )
        $Iscc = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $Iscc) {
        throw "Inno Setup compiler (ISCC.exe) not found."
    }
    & $Iscc (Join-Path $ScriptDir "installer.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed" }
    Write-Host "Installer created: $(Join-Path $RootDir 'dist\CTI-Advisory-Studio-Setup.exe')" -ForegroundColor Green
} else {
    Write-Host "PyInstaller bundle ready: $DistAppDir" -ForegroundColor Green
}
