# Removes the scheduled task. Keeps C:\ProgramData\Driftguard (baseline, key, log).
param([string]$TaskName = "Driftguard check")
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "Removed '$TaskName'. Data left in $env:ProgramData\Driftguard"
