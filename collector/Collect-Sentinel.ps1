<#
  SabiWatch (formerly Sentinel) - collector
  Reads security and health facts from this Windows computer, saves a JSON report,
  and sends it to the SabiWatch dashboard. READ-ONLY: it never changes any setting.

  Normal run (by the scheduled task):  Collect-Sentinel.ps1
  Collect without sending:             Collect-Sentinel.ps1 -NoSend
  Send a saved/demo report file:       Collect-Sentinel.ps1 -ReportFile .\demo\SERVER01-DEMO.json

  Settings are read from C:\Sentinel\collector.config.json (written by Install-Sentinel.ps1).
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = 'C:\Sentinel\collector.config.json',
    [string]$ReportFile,
    [switch]$NoSend,
    [string]$Root = 'C:\Sentinel'
)

$ErrorActionPreference = 'Stop'
$LogFile = Join-Path $Root 'Logs\collector.log'
$errors  = New-Object System.Collections.Generic.List[string]

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    try { Add-Content -Path $LogFile -Value $line } catch { }
    Write-Host $line
}

# Run one section; if it fails, record the error and carry on with the rest
function Try-Section([string]$name, [scriptblock]$block, $fallback) {
    try { return & $block }
    catch {
        $errors.Add(('{0}: {1}' -f $name, $_.Exception.Message))
        return $fallback
    }
}

foreach ($d in @("$Root\Reports", "$Root\Logs")) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

$config = $null
if (Test-Path $ConfigPath) {
    $config = Get-Content $ConfigPath -Raw | ConvertFrom-Json
} elseif (-not $NoSend) {
    Write-Log "Config file not found: $ConfigPath. Run Install-Sentinel.ps1 first, or use -NoSend."
    exit 2
}

# ---------------------------------------------------------------------------
# Send an existing report file (used for the demo machines)
# ---------------------------------------------------------------------------
function Send-Report([string]$json) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $resp = Invoke-RestMethod -Uri $config.ServerUrl -Method Post -Body $bytes `
        -ContentType 'application/json; charset=utf-8' `
        -Headers @{ 'X-Sentinel-Token' = $config.Token } -TimeoutSec 30
    return $resp
}

if ($ReportFile) {
    $json = Get-Content $ReportFile -Raw
    $resp = Send-Report $json
    Write-Log ("Sent {0}: score {1} ({2}), {3} findings" -f (Split-Path $ReportFile -Leaf), $resp.score, $resp.status, $resp.findings)
    exit 0
}

Write-Log 'Collection started'

# ---------------------------------------------------------------------------
# 1. Host identity and uptime
# ---------------------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$hostInfo = [ordered]@{
    name         = $env:COMPUTERNAME
    os           = $os.Caption
    build        = [string]$os.BuildNumber
    model        = $(if ([string]$cs.Model -like "$($cs.Manufacturer)*") { [string]$cs.Model } else { ('{0} {1}' -f $cs.Manufacturer, $cs.Model).Trim() })
    last_boot    = $os.LastBootUpTime.ToString('s')
    uptime_hours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
}

# ---------------------------------------------------------------------------
# 2. Firewall profiles
# ---------------------------------------------------------------------------
# @( ) keeps results as lists: PowerShell turns a one-item list into a single value
$firewall = @(Try-Section 'firewall' {
    @(Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{ profile = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') }
    })
} @())

# ---------------------------------------------------------------------------
# 3. Microsoft Defender antivirus
# ---------------------------------------------------------------------------
$defender = Try-Section 'defender' {
    $mp = Get-MpComputerStatus
    [ordered]@{
        available          = $true
        antivirus          = [bool]$mp.AntivirusEnabled
        realtime           = [bool]$mp.RealTimeProtectionEnabled
        signature_age_days = [int]$mp.AntivirusSignatureAge
    }
} ([ordered]@{ available = $false })

# ---------------------------------------------------------------------------
# 4. Latest installed Windows update
# ---------------------------------------------------------------------------
$updates = Try-Section 'updates' {
    $last = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last) {
        [ordered]@{
            last_installed = $last.InstalledOn.ToString('yyyy-MM-dd')
            hotfix         = [string]$last.HotFixID
            days_since     = [int]((Get-Date) - $last.InstalledOn).TotalDays
        }
    } else { [ordered]@{ last_installed = $null; days_since = $null } }
} ([ordered]@{ last_installed = $null; days_since = $null })

# ---------------------------------------------------------------------------
# 5. Local accounts: administrators and the Guest account
# ---------------------------------------------------------------------------
$admins = @(Try-Section 'admins' {
    # S-1-5-32-544 is the built-in Administrators group in every language of Windows
    @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name })
} '__failed__')
if ($admins -contains '__failed__') {
    # Fallback: Get-LocalGroupMember fails when the group holds a deleted or cloud account
    $admins = @(Try-Section 'admins-net' {
        $lines = @(net localgroup administrators)
        $dash = 0
        for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^-{5,}') { $dash = $i; break } }
        @($lines[($dash + 1)..($lines.Count - 1)] | Where-Object { $_ -and $_ -notmatch 'command completed' })
    } @())
}
$guest = Try-Section 'guest' {
    $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
    [bool]($g -and $g.Enabled)
} $null
$enabledUsers = Try-Section 'users' { @(Get-LocalUser | Where-Object Enabled).Count } $null
$accounts = [ordered]@{ admins = @($admins); guest_enabled = $guest; enabled_users = $enabledUsers }

# ---------------------------------------------------------------------------
# 6. Remote Desktop and listening ports
# ---------------------------------------------------------------------------
$rdp = Try-Section 'rdp' {
    (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections).fDenyTSConnections -eq 0
} $null

$listening = @(Try-Section 'ports' {
    $procNames = @{}
    Get-Process | ForEach-Object { $procNames[$_.Id] = $_.ProcessName }
    @(Get-NetTCPConnection -State Listen |
        Sort-Object LocalPort, LocalAddress -Unique |
        Select-Object -First 150 |
        ForEach-Object {
            $pn = $procNames[[int]$_.OwningProcess]
            if (-not $pn) { $pn = 'pid ' + $_.OwningProcess }
            [ordered]@{ port = [int]$_.LocalPort; address = [string]$_.LocalAddress; process = $pn }
        })
} @())

# ---------------------------------------------------------------------------
# 7. BitLocker on the system drive
# ---------------------------------------------------------------------------
$bitlocker = Try-Section 'bitlocker' {
    $bv = Get-BitLockerVolume -MountPoint $env:SystemDrive
    [ordered]@{ available = $true; os_volume_protected = ([string]$bv.ProtectionStatus -eq 'On') }
} ([ordered]@{ available = $false })

# ---------------------------------------------------------------------------
# 8. Failed sign-ins in the last 24 hours (Security log, event 4625)
# ---------------------------------------------------------------------------
$logons = Try-Section 'logons' {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 500)
    } catch {
        if ($_.Exception.Message -match 'No events were found') { $ev = @() } else { throw }
    }
    $top = @($ev | ForEach-Object { [string]$_.Properties[5].Value } |
        Group-Object | Sort-Object Count -Descending | Select-Object -First 3 |
        ForEach-Object { [ordered]@{ account = $_.Name; count = $_.Count } })
    [ordered]@{ available = $true; failed_24h = $ev.Count; top_failed = $top }
} ([ordered]@{ available = $false })

# ---------------------------------------------------------------------------
# 9. Memory and disk
# ---------------------------------------------------------------------------
$resources = Try-Section 'resources' {
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 } | ForEach-Object {
        [ordered]@{
            drive    = [string]$_.DeviceID
            size_gb  = [math]::Round($_.Size / 1GB, 2)
            free_gb  = [math]::Round($_.FreeSpace / 1GB, 2)
            free_pct = [math]::Round(100 * $_.FreeSpace / $_.Size, 2)
        }
    })
    [ordered]@{
        memory_total_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
        memory_free_pct = [math]::Round(100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize, 2)
        disk            = $disks
    }
} ([ordered]@{ disk = @() })

# ---------------------------------------------------------------------------
# 10. File integrity: SHA-256 fingerprints of important files
# ---------------------------------------------------------------------------
$watch = @("$env:windir\System32\drivers\etc\hosts")
if ($config -and $config.WatchFiles) { $watch += @($config.WatchFiles) }
$integrity = @(foreach ($path in ($watch | Select-Object -Unique)) {
    try {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            [ordered]@{ path = $path; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }
        } else { $errors.Add("integrity: file not found $path") }
    } catch { $errors.Add(('integrity: {0}: {1}' -f $path, $_.Exception.Message)) }
})

# ---------------------------------------------------------------------------
# Build, save and send the report
# ---------------------------------------------------------------------------
$report = [ordered]@{
    schema           = 1
    collector        = 'sentinel-ps 1.0'
    collected_at     = (Get-Date).ToString('o')
    host             = $hostInfo
    firewall         = $firewall
    defender         = $defender
    updates          = $updates
    accounts         = $accounts
    rdp_enabled      = $rdp
    listening        = $listening
    bitlocker        = $bitlocker
    logons           = $logons
    resources        = $resources
    integrity        = $integrity
    collector_errors = @($errors)
}
$json = $report | ConvertTo-Json -Depth 6 -Compress

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$outFile = Join-Path $Root ("Reports\{0}_{1}.json" -f $env:COMPUTERNAME, $stamp)
[System.IO.File]::WriteAllText($outFile, $json, (New-Object System.Text.UTF8Encoding($false)))

# Keep only the newest 50 local reports
Get-ChildItem (Join-Path $Root 'Reports') -Filter '*.json' | Sort-Object LastWriteTime -Descending |
    Select-Object -Skip 50 | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Log ("Report saved: {0} ({1} sections had errors)" -f $outFile, $errors.Count)
foreach ($e in $errors) { Write-Log "  note: $e" }

if ($NoSend) { exit 0 }
try {
    $resp = Send-Report $json
    Write-Log ("Sent to dashboard: score {0} ({1}), {2} findings" -f $resp.score, $resp.status, $resp.findings)
    exit 0
} catch {
    Write-Log ("Send failed: {0}. The report is saved locally and can be re-sent with -ReportFile." -f $_.Exception.Message)
    exit 1
}
