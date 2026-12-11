param(
    [string]$TaskName = "CTI Advisory Surveillance",
    [ValidatePattern('^\d{2}:\d{2}$')]
    [string]$At = "05:00"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $root ".venv\Scripts\python.exe"
$launcher = Join-Path $root "run_daily.bat"

if (-not (Test-Path $python)) {
    throw "Python environment not found. Run the setup commands in README.md first."
}

$timeOfDay = [TimeSpan]::ParseExact($At, "hh\:mm", [Globalization.CultureInfo]::InvariantCulture)
$runAt = (Get-Date).Date.Add($timeOfDay)
$command = Join-Path $env:SystemRoot "System32\cmd.exe"
$action = New-ScheduledTaskAction `
    -Execute $command `
    -Argument ("/d /c `"`"{0}`"`"" -f $launcher) `
    -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At $runAt
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 1)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Principal $principal `
    -Description "Runs the CTI advisory daily scan as the current user." `
    -Force | Out-Null

Write-Host "Registered '$TaskName' to run daily at $At as $user."
