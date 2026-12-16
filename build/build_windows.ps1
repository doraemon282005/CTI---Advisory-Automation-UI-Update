<#
.SYNOPSIS
Builds CTI Advisory Studio single-click .exe (React UI -> PyInstaller --onefile) and optional Inno Setup installer.
#>
param(
    [switch]$SkipNpmInstall,
    [switch]$SkipInstaller,
    [switch]$SkipRust,
    [switch]$OneDir,
    [switch]$RunSmokeTest
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$UiDir = Join-Path $RootDir "app_ui"
$RustDir = Join-Path $RootDir "rust\cti_core"

# Prefer local .venv, falling back to sibling ..\Codebase\.venv when shared in development
$LocalVenvPython = Join-Path $RootDir ".venv\Scripts\python.exe"
$SiblingVenvPython = Join-Path (Split-Path -Parent $RootDir) "Codebase\.venv\Scripts\python.exe"
if (Test-Path $LocalVenvPython) {
    $VenvDir = Join-Path $RootDir ".venv"
} elseif (Test-Path $SiblingVenvPython) {
    $VenvDir = Join-Path (Split-Path -Parent $RootDir) "Codebase\.venv"
} else {
    throw "Virtual environment Python not found at $LocalVenvPython or $SiblingVenvPython"
}

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$MaturinExe = Join-Path $VenvDir "Scripts\maturin.exe"
& $VenvPython -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller module not found in $VenvPython"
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

$UiModules = Join-Path $UiDir "node_modules"
$SiblingUiModules = Join-Path (Split-Path -Parent $RootDir) "Codebase\app_ui\node_modules"
$UiDist = Join-Path $UiDir "dist\index.html"

if ((Test-Path $UiDist) -and -not (Test-Path $UiModules) -and $SkipNpmInstall) {
    Write-Host "==> [1/4] Reusing compiled React UI at $UiDir\dist..." -ForegroundColor Cyan
} else {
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

    $CreatedJunction = $false
    if (-not (Test-Path $UiModules) -and (Test-Path $SiblingUiModules)) {
        cmd /c "mklink /J `"$UiModules`" `"$SiblingUiModules`"" | Out-Null
        $CreatedJunction = $true
    }

    Write-Host "==> [1/4] Building React + Vite frontend in $UiDir..." -ForegroundColor Cyan
    Push-Location $UiDir
    try {
        if (-not $SkipNpmInstall -and -not (Test-Path $UiModules)) {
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
        if ($CreatedJunction -and (Test-Path $UiModules)) {
            cmd /c "rmdir `"$UiModules`"" | Out-Null
        }
    }
}

Write-Host "==> [2/4] Cleaning previous PyInstaller dist/build outputs..." -ForegroundColor Cyan
$DistAppDir = Join-Path $RootDir "dist\CTI Advisory Studio"
$DistOneFile = Join-Path $RootDir "dist\CTI Advisory Studio.exe"
$RootOneFile = Join-Path $RootDir "CTI Advisory Studio.exe"
$BuildWorkDir = Join-Path $RootDir "build\pyinstaller_work"
if (Test-Path $DistAppDir) { Remove-Item -Recurse -Force $DistAppDir }
if (Test-Path $DistOneFile) { Remove-Item -Force $DistOneFile }
if (Test-Path $BuildWorkDir) { Remove-Item -Recurse -Force $BuildWorkDir }

if ($OneDir) {
    $env:CTI_BUILD_ONEDIR = "1"
    Write-Host "==> [3/4] Packaging Windows desktop app with PyInstaller (--onedir)..." -ForegroundColor Cyan
} else {
    $env:CTI_BUILD_ONEDIR = "0"
    Write-Host "==> [3/4] Packaging single-click CTI Advisory Studio.exe (--onefile)..." -ForegroundColor Cyan
}

Push-Location $RootDir
try {
    & $VenvPython -m PyInstaller --noconfirm --clean --workpath $BuildWorkDir --distpath (Join-Path $RootDir "dist") (Join-Path $ScriptDir "cti_advisory_studio.spec")
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }
} finally {
    Pop-Location
    Remove-Item Env:CTI_BUILD_ONEDIR -ErrorAction SilentlyContinue
}

if (-not $OneDir) {
    if (-not (Test-Path $DistOneFile)) {
        throw "Expected single-file executable was not created at $DistOneFile"
    }
    Copy-Item -Force $DistOneFile $RootOneFile
    $ExeToTest = $DistOneFile
    Write-Host "Single-click executable ready: $RootOneFile" -ForegroundColor Green
    Write-Host "Distribution executable copy: $DistOneFile" -ForegroundColor Green
} else {
    $Forbidden = @("config.json", "data", "reports", "logs")
    foreach ($item in $Forbidden) {
        $Check1 = Join-Path $DistAppDir $item
        $Check2 = Join-Path $DistAppDir "_internal\$item"
        if ((Test-Path $Check1) -or (Test-Path $Check2)) {
            throw "Forbidden runtime/personal path bundled into dist: $item"
        }
    }
    $ExeToTest = Join-Path $DistAppDir "CTI Advisory Studio.exe"
}

if ($RunSmokeTest) {
    Write-Host "==> Running standalone .exe end-to-end smoke test..." -ForegroundColor Cyan
    $SmokeOut = Join-Path $RootDir "build\smoke_test_result.json"
    $SmokeTmp = Join-Path $RootDir "build\_smoke_tmp"
    if (Test-Path $SmokeOut) { Remove-Item -Force $SmokeOut }
    New-Item -ItemType Directory -Force -Path $SmokeTmp | Out-Null
    try {
        $Psi = New-Object System.Diagnostics.ProcessStartInfo
        $Psi.FileName = $ExeToTest
        $Psi.WorkingDirectory = $RootDir
        $Psi.Arguments = "--smoke-test --smoke-output `"$SmokeOut`""
        $Psi.UseShellExecute = $false
        $Psi.RedirectStandardOutput = $true
        $Psi.RedirectStandardError = $true
        $Psi.EnvironmentVariables["TEMP"] = $SmokeTmp
        $Psi.EnvironmentVariables["TMP"] = $SmokeTmp
        $Proc = [System.Diagnostics.Process]::Start($Psi)
        $StdOut = $Proc.StandardOutput.ReadToEnd()
        $StdErr = $Proc.StandardError.ReadToEnd()
        $Proc.WaitForExit()
        if ($Proc.ExitCode -ne 0) {
            $ErrText = if (Test-Path $SmokeOut) { Get-Content $SmokeOut -Raw } else { "No smoke output file created. STDOUT=$StdOut STDERR=$StdErr" }
            throw "Executable smoke test failed (exit $($Proc.ExitCode)): $ErrText"
        }
        Write-Host "Smoke test passed: $(Get-Content $SmokeOut -Raw)" -ForegroundColor Green
    } finally {
        if (Test-Path $SmokeTmp) { Remove-Item -Recurse -Force $SmokeTmp -ErrorAction SilentlyContinue }
    }
}

if ($OneDir -and -not $SkipInstaller) {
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
}
