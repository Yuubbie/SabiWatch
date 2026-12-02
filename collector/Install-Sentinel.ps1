<#
  SabiWatch (formerly Sentinel) - installer for the collector
  Run in an Administrator PowerShell window, from the folder that contains Collect-Sentinel.ps1:

    powershell -ExecutionPolicy Bypass -File .\Install-Sentinel.ps1 -Token $pcToken

  where $pcToken comes from the dashboard:  php lib\cli.php add-pc <COMPUTERNAME>  (one token per computer)

  What it does:
    1. Creates C:\Sentinel (Reports, Logs) and limits access to Administrators and SYSTEM
    2. Copies the collector there and writes collector.config.json
    3. Registers a scheduled task "Sentinel Collector" that runs every 4 hours as SYSTEM
    4. Runs the collector once so the machine appears on the dashboard straight away
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$ServerUrl = 'http://localhost/sentinel/ingest.php',
    [int]$EveryHours = 4,
    [string[]]$WatchFiles = @()
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Please run this in an Administrator PowerShell window.' -ForegroundColor Red
    exit 1
}

$Root = 'C:\Sentinel'
foreach ($d in @($Root, "$Root\Reports", "$Root\Logs")) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

# Only Administrators and SYSTEM may read the folder (it holds the token and the reports)
icacls $Root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null

$src = Join-Path $PSScriptRoot 'Collect-Sentinel.ps1'
Copy-Item $src "$Root\Collect-Sentinel.ps1" -Force
Unblock-File "$Root\Collect-Sentinel.ps1"

$cfg = [ordered]@{ ServerUrl = $ServerUrl; Token = $Token; WatchFiles = $WatchFiles }
[System.IO.File]::WriteAllText("$Root\collector.config.json", ($cfg | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))

$action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\Collect-Sentinel.ps1`""
$trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours $EveryHours)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
# Laptops: Windows defaults to "don't start on battery" and "stop if unplugged", which leaves a laptop unmonitored
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'Sentinel Collector' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Installed. The collector will run every $EveryHours hours as SYSTEM." -ForegroundColor Green
Write-Host 'Running it once now...'
& "$Root\Collect-Sentinel.ps1"
