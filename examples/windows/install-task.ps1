<#
.SYNOPSIS
  Sets up Driftguard on Windows: config, key, first baseline and an hourly
  scheduled task that runs "driftguard check" as SYSTEM.

.EXAMPLE
  # In an elevated PowerShell, from the repository folder:
  pip install .
  powershell -ExecutionPolicy Bypass -File examples\windows\install-task.ps1

.EXAMPLE
  # Every 30 minutes instead of every hour:
  .\examples\windows\install-task.ps1 -IntervalMinutes 30
#>
param(
    [int]$IntervalMinutes = 60,
    [string]$TaskName = "Driftguard check"
)
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this script in an elevated (Administrator) PowerShell." }

$exe = (Get-Command driftguard -ErrorAction SilentlyContinue).Source
if (-not $exe) { throw "driftguard not found in PATH. Install it first: pip install ." }

$data = Join-Path $env:ProgramData "Driftguard"
New-Item -ItemType Directory -Force -Path $data | Out-Null
$conf = Join-Path $data "driftguard.conf"
if (-not (Test-Path $conf)) {
    Copy-Item (Join-Path $PSScriptRoot "driftguard.conf") $conf
    Write-Host "Config written to $conf"
}
# Only Administrators and SYSTEM may touch Driftguard's folder.
icacls $data /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null

if (-not (Test-Path (Join-Path $data "key"))) { & $exe genkey }
if (-not (Test-Path (Join-Path $data "baseline.json"))) { & $exe init }

$action = New-ScheduledTaskAction -Execute $exe -Argument "check -q --color never"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopOnIdleEnd `
    -ExecutionTimeLimit (New-TimeSpan -Hours 2) -Priority 7
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host ""
Write-Host "Scheduled task '$TaskName' runs every $IntervalMinutes min as SYSTEM."
Write-Host "Alerts: Event Viewer > Windows Logs > Application, source 'Driftguard' (IDs 100/101),"
Write-Host "        and $data\driftguard.log"
Write-Host "Run now:  Start-ScheduledTask -TaskName '$TaskName'"
Write-Host "Remove:   Unregister-ScheduledTask -TaskName '$TaskName'"
