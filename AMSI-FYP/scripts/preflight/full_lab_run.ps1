#Requires -RunAsAdministrator
# AMSI Research Platform - Full Lab Run
# This script runs ALL safe experiments and collects telemetry
# Run as Administrator on the lab VM

param(
    [string]$OutputDir = "C:\amsi-research-output"
)

$ErrorActionPreference = "Continue"
$startTime = Get-Date

# Create output directory
New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null
$runId = "run_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
$runDir = Join-Path $OutputDir $runId
New-Item -Path $runDir -ItemType Directory -Force | Out-Null

Write-Host "============================================" -ForegroundColor Cyan
Write-Host " AMSI Research Platform - Full Lab Run" -ForegroundColor Cyan
Write-Host " Run ID: $runId" -ForegroundColor Cyan
Write-Host " Output: $runDir" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# ============================================================
# PHASE 1: PREFLIGHT
# ============================================================
Write-Host "=== PHASE 1: PREFLIGHT ===" -ForegroundColor Yellow

$preflight = [ordered]@{
    run_id = $runId
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    hostname = $env:COMPUTERNAME
    os_caption = (Get-CimInstance Win32_OperatingSystem).Caption
    os_build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    os_version = (Get-CimInstance Win32_OperatingSystem).Version
    architecture = $env:PROCESSOR_ARCHITECTURE
    ps_version = $PSVersionTable.PSVersion.ToString()
    ps_edition = $PSVersionTable.PSEdition
    is_admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Defender
try {
    $mp = Get-MpComputerStatus
    $preflight.defender_realtime = $mp.RealTimeProtectionEnabled
    $preflight.defender_signature_version = $mp.AntivirusSignatureVersion
    $preflight.defender_engine_version = $mp.AMEngineVersion
    $preflight.defender_platform_version = $mp.AMProductVersion
    $preflight.defender_tamper_protection = $mp.IsTamperProtected
    Write-Host "  Defender: RealTime=$($mp.RealTimeProtectionEnabled), Sigs=$($mp.AntivirusSignatureVersion)" -ForegroundColor Green
} catch {
    $preflight.defender_status = "unavailable"
    Write-Host "  Defender: UNAVAILABLE" -ForegroundColor Red
}

# Sysmon
$sysmon = Get-Service Sysmon* -ErrorAction SilentlyContinue
$preflight.sysmon_installed = $null -ne $sysmon
if ($sysmon) {
    $preflight.sysmon_status = $sysmon.Status.ToString()
    Write-Host "  Sysmon: $($sysmon.Status)" -ForegroundColor Green
} else {
    Write-Host "  Sysmon: NOT INSTALLED" -ForegroundColor DarkYellow
}

# Firewall
$fwProfiles = Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }
$preflight.firewall_profiles = $fwProfiles -join "; "

# PowerShell Logging
$sbl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
$ml = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue
$preflight.scriptblock_logging = if ($sbl.EnableScriptBlockLogging -eq 1) { $true } else { $false }
$preflight.module_logging = if ($ml.EnableModuleLogging -eq 1) { $true } else { $false }
Write-Host "  ScriptBlockLogging: $($preflight.scriptblock_logging)" -ForegroundColor $(if ($preflight.scriptblock_logging) { "Green" } else { "Red" })
Write-Host "  ModuleLogging: $($preflight.module_logging)" -ForegroundColor $(if ($preflight.module_logging) { "Green" } else { "Red" })

# Event Log channels
$channels = @(
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Security",
    "System",
    "Application",
    "Windows PowerShell"
)
$channelStatus = @{}
foreach ($ch in $channels) {
    try {
        $log = Get-WinEvent -ListLog $ch -ErrorAction Stop
        $channelStatus[$ch] = @{ enabled = $log.IsEnabled; records = $log.RecordCount }
        Write-Host "  $ch : $($log.RecordCount) events" -ForegroundColor Green
    } catch {
        $channelStatus[$ch] = @{ enabled = $false; records = 0 }
        Write-Host "  $ch : NOT AVAILABLE" -ForegroundColor DarkYellow
    }
}
$preflight.event_channels = $channelStatus

# ETW Providers
$etwProviders = @(
    "Microsoft-Antimalware-Scan-Interface",
    "Microsoft-Windows-PowerShell",
    "Microsoft-Windows-Kernel-Audit-API-Calls"
)
$etwStatus = @{}
foreach ($p in $etwProviders) {
    $found = logman query providers 2>$null | Select-String $p
    $etwStatus[$p] = $null -ne $found
    Write-Host "  ETW $p : $(if ($found) { 'REGISTERED' } else { 'NOT FOUND' })" -ForegroundColor $(if ($found) { "Green" } else { "DarkYellow" })
}
$preflight.etw_providers = $etwStatus

# Disk
$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -gt 0 } | ForEach-Object {
    @{ root = $_.Root; free_gb = [math]::Round($_.Free / 1GB, 1); used_gb = [math]::Round($_.Used / 1GB, 1) }
}
$preflight.disk = $drives

# Time
$preflight.timezone = (Get-TimeZone).Id
$preflight.utc_offset = (Get-TimeZone).BaseUtcOffset.ToString()

# Network
$preflight.ip_addresses = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne "127.0.0.1" } | ForEach-Object { "$($_.InterfaceAlias):$($_.IPAddress)" }) -join "; "

# Save preflight
$preflightPath = Join-Path $runDir "preflight.json"
$preflight | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 $preflightPath
Write-Host "`n  Preflight saved to $preflightPath" -ForegroundColor Cyan

# ============================================================
# PHASE 2: PRE-EXPERIMENT BASELINE EVENT SNAPSHOT
# ============================================================
Write-Host "`n=== PHASE 2: BASELINE SNAPSHOT ===" -ForegroundColor Yellow

$baselineTime = Get-Date
Write-Host "  Baseline timestamp: $baselineTime"

# Record current event counts
$baselineCounts = @{}
foreach ($ch in $channels) {
    try {
        $log = Get-WinEvent -ListLog $ch -ErrorAction Stop
        $baselineCounts[$ch] = $log.RecordCount
    } catch {
        $baselineCounts[$ch] = 0
    }
}
Write-Host "  Baseline event counts recorded"

# ============================================================
# PHASE 3: GROUP A - BASELINE EXPERIMENTS
# ============================================================
Write-Host "`n=== PHASE 3: GROUP A - BASELINE CONTROLS ===" -ForegroundColor Yellow

$results = @()

# A01: Benign PowerShell
Write-Host "  Running A01: Benign PowerShell commands..." -ForegroundColor White
$a01Start = Get-Date
try {
    $date = Get-Date
    $procs = Get-Process | Select-Object -First 3 Name, Id
    $results += @{ test_id = "A01"; name = "Benign PowerShell"; status = "passed"; start = $a01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A01: PASSED" -ForegroundColor Green
} catch {
    $results += @{ test_id = "A01"; name = "Benign PowerShell"; status = "failed"; error = $_.Exception.Message; start = $a01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A01: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# A02: Arithmetic script
Write-Host "  Running A02: Arithmetic script..." -ForegroundColor White
$a02Start = Get-Date
try {
    $sum = 1..100 | ForEach-Object { $_ * 2 } | Measure-Object -Sum
    $results += @{ test_id = "A02"; name = "Arithmetic script"; status = "passed"; output = "sum=$($sum.Sum)"; start = $a02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A02: PASSED (sum=$($sum.Sum))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "A02"; name = "Arithmetic script"; status = "failed"; error = $_.Exception.Message; start = $a02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
}

# A03: Launch/close notepad
Write-Host "  Running A03: Launch and close notepad..." -ForegroundColor White
$a03Start = Get-Date
try {
    $p = Start-Process notepad -PassThru
    Start-Sleep -Seconds 2
    Stop-Process $p -Force -ErrorAction SilentlyContinue
    $results += @{ test_id = "A03"; name = "Process launch/close"; status = "passed"; process_id = $p.Id; start = $a03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A03: PASSED (PID=$($p.Id))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "A03"; name = "Process launch/close"; status = "failed"; error = $_.Exception.Message; start = $a03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
}

# A04: Memory alloc/free (benign)
Write-Host "  Running A04: Benign memory allocation..." -ForegroundColor White
$a04Start = Get-Date
try {
    $code = @"
using System;
using System.Runtime.InteropServices;
public class MemTest {
    [DllImport("kernel32.dll")]
    public static extern IntPtr VirtualAlloc(IntPtr addr, uint size, uint type, uint protect);
    [DllImport("kernel32.dll")]
    public static extern bool VirtualFree(IntPtr addr, uint size, uint type);
    public static string Test() {
        IntPtr mem = VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04);
        if (mem != IntPtr.Zero) {
            Marshal.WriteByte(mem, 0x41);
            byte b = Marshal.ReadByte(mem);
            VirtualFree(mem, 0, 0x8000);
            return "allocated_and_freed_byte=" + b;
        }
        return "allocation_failed";
    }
}
"@
    Add-Type -TypeDefinition $code -Language CSharp
    $memResult = [MemTest]::Test()
    $results += @{ test_id = "A04"; name = "Benign memory alloc/free"; status = "passed"; output = $memResult; start = $a04Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A04: PASSED ($memResult)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "A04"; name = "Benign memory alloc/free"; status = "failed"; error = $_.Exception.Message; start = $a04Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A04: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# A05: File I/O
Write-Host "  Running A05: File I/O test..." -ForegroundColor White
$a05Start = Get-Date
try {
    $testDir = "C:\temp\amsi_test"
    New-Item -Path $testDir -ItemType Directory -Force | Out-Null
    "benign test data $(Get-Date)" | Out-File -Encoding utf8 "$testDir\benign.txt"
    $content = Get-Content "$testDir\benign.txt"
    Remove-Item "$testDir\benign.txt" -Force
    $results += @{ test_id = "A05"; name = "File I/O"; status = "passed"; start = $a05Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
    Write-Host "    A05: PASSED" -ForegroundColor Green
} catch {
    $results += @{ test_id = "A05"; name = "File I/O"; status = "failed"; error = $_.Exception.Message; start = $a05Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_a_baseline"; safety = "benign" }
}

# ============================================================
# PHASE 4: GROUP B - SUSPICIOUS BEHAVIOUR SIMULATIONS
# ============================================================
Write-Host "`n=== PHASE 4: GROUP B - SUSPICIOUS SIMULATIONS ===" -ForegroundColor Yellow

# B01: Script with suspicious API names as INERT strings
Write-Host "  Running B01: Inert suspicious string references..." -ForegroundColor White
$b01Start = Get-Date
try {
    $suspiciousNames = @(
        "VirtualProtect",
        "GetProcAddress",
        "AmsiScanBuffer",
        "LoadLibrary",
        "VirtualAlloc",
        "NtProtectVirtualMemory"
    )
    $inertOutput = "These are string variables only: $($suspiciousNames -join ', '). No API calls made."
    $results += @{ test_id = "B01"; name = "Inert suspicious strings"; status = "passed"; output = "6 inert string references logged"; start = $b01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B01: PASSED (6 inert strings referenced)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "B01"; name = "Inert suspicious strings"; status = "failed"; error = $_.Exception.Message; start = $b01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
}

# B02: VirtualProtect on dummy data (NOT amsi.dll, NOT code)
Write-Host "  Running B02: VirtualProtect on dummy data region..." -ForegroundColor White
$b02Start = Get-Date
try {
    $code2 = @"
using System;
using System.Runtime.InteropServices;
public class VPTest {
    [DllImport("kernel32.dll")]
    public static extern IntPtr VirtualAlloc(IntPtr addr, uint size, uint type, uint protect);
    [DllImport("kernel32.dll")]
    public static extern bool VirtualProtect(IntPtr addr, uint size, uint newProtect, out uint oldProtect);
    [DllImport("kernel32.dll")]
    public static extern bool VirtualFree(IntPtr addr, uint size, uint type);
    public static string Test() {
        IntPtr mem = VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04);
        if (mem == IntPtr.Zero) return "alloc_failed";
        Marshal.WriteByte(mem, 0x42);
        uint oldProtect;
        bool changed = VirtualProtect(mem, 4096, 0x40, out oldProtect);
        string result = "vp_called=" + changed + ",old_protect=" + oldProtect;
        VirtualProtect(mem, 4096, oldProtect, out oldProtect);
        VirtualFree(mem, 0, 0x8000);
        return result;
    }
}
"@
    Add-Type -TypeDefinition $code2 -Language CSharp
    $vpResult = [VPTest]::Test()
    $results += @{ test_id = "B02"; name = "VirtualProtect on dummy region"; status = "passed"; output = $vpResult; start = $b02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B02: PASSED ($vpResult)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "B02"; name = "VirtualProtect on dummy region"; status = "failed"; error = $_.Exception.Message; start = $b02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B02: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# B03: Synthetic event injection into test dataset (file-based, not real event log)
Write-Host "  Running B03: Synthetic event injection..." -ForegroundColor White
$b03Start = Get-Date
try {
    $syntheticEvent = @{
        event_id = "synthetic_$(New-Guid)"
        timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
        source = "synthetic_injection"
        event_code = 4104
        description = "Simulated script block with suspicious content: [SYNTHETIC] AmsiScanBuffer reference"
        is_synthetic = $true
        test_id = "B03"
    }
    $syntheticPath = Join-Path $runDir "synthetic_events.json"
    $syntheticEvent | ConvertTo-Json | Out-File -Encoding utf8 -Append $syntheticPath
    $results += @{ test_id = "B03"; name = "Synthetic event injection"; status = "passed"; output = "Written to $syntheticPath"; start = $b03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B03: PASSED" -ForegroundColor Green
} catch {
    $results += @{ test_id = "B03"; name = "Synthetic event injection"; status = "failed"; error = $_.Exception.Message; start = $b03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
}

# B04: Simulate logging gap (brief pause between log reads)
Write-Host "  Running B04: Logging gap simulation..." -ForegroundColor White
$b04Start = Get-Date
try {
    $preCount = (Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId
    Start-Sleep -Seconds 3
    $postCount = (Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId
    $results += @{ test_id = "B04"; name = "Logging gap simulation"; status = "passed"; output = "pre=$preCount,post=$postCount"; start = $b04Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B04: PASSED" -ForegroundColor Green
} catch {
    $results += @{ test_id = "B04"; name = "Logging gap simulation"; status = "failed"; error = $_.Exception.Message; start = $b04Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
}

# B05: AMSI keywords in comments/strings only
Write-Host "  Running B05: AMSI keywords in comments..." -ForegroundColor White
$b05Start = Get-Date
try {
    # These are comments and strings - no actual API calls
    # Keywords: AmsiInitialize, AmsiOpenSession, AmsiScanBuffer, AmsiCloseSession, AmsiUninitialize
    $amsiKeywordList = "AmsiInitialize AmsiOpenSession AmsiScanBuffer AmsiScanString AmsiCloseSession AmsiUninitialize amsiInitFailed AmsiUtils SetValue NonPublic Static"
    $keywordCount = ($amsiKeywordList -split ' ').Count
    $results += @{ test_id = "B05"; name = "AMSI keywords as strings"; status = "passed"; output = "$keywordCount keywords referenced as inert strings"; start = $b05Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
    Write-Host "    B05: PASSED ($keywordCount inert keyword references)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "B05"; name = "AMSI keywords as strings"; status = "failed"; error = $_.Exception.Message; start = $b05Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_b_suspicious"; safety = "simulation" }
}

# ============================================================
# PHASE 5: TELEMETRY COLLECTION
# ============================================================
Write-Host "`n=== PHASE 5: TELEMETRY COLLECTION ===" -ForegroundColor Yellow

$endTime = Get-Date

# Collect PowerShell Operational events since baseline
Write-Host "  Collecting PowerShell Operational events..." -ForegroundColor White
try {
    $psEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-PowerShell/Operational"
        StartTime = $baselineTime
    } -ErrorAction SilentlyContinue
    if ($psEvents) {
        $psEventsExport = $psEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                LevelDisplayName = $_.LevelDisplayName
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 2000))
                ProcessId = $_.ProcessId
                UserId = if ($_.UserId) { $_.UserId.Value } else { $null }
            }
        }
        $psEventsExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "powershell_operational.json")
        Write-Host "    Collected $($psEvents.Count) PowerShell events" -ForegroundColor Green
    } else {
        Write-Host "    No PowerShell events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    PowerShell events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Defender events
Write-Host "  Collecting Defender events..." -ForegroundColor White
try {
    $defEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-Windows Defender/Operational"
        StartTime = $baselineTime
    } -ErrorAction SilentlyContinue
    if ($defEvents) {
        $defEventsExport = $defEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                LevelDisplayName = $_.LevelDisplayName
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 2000))
                ProcessId = $_.ProcessId
            }
        }
        $defEventsExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "defender_operational.json")
        Write-Host "    Collected $($defEvents.Count) Defender events" -ForegroundColor Green
    } else {
        Write-Host "    No Defender events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    Defender events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Security events (4688 process creation)
Write-Host "  Collecting Security events..." -ForegroundColor White
try {
    $secEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Security"
        Id = 4688
        StartTime = $baselineTime
    } -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($secEvents) {
        $secEventsExport = $secEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 2000))
                ProcessId = $_.ProcessId
            }
        }
        $secEventsExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "security_4688.json")
        Write-Host "    Collected $($secEvents.Count) Security 4688 events" -ForegroundColor Green
    } else {
        Write-Host "    No Security 4688 events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    Security events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Windows PowerShell (classic) events
Write-Host "  Collecting Windows PowerShell classic events..." -ForegroundColor White
try {
    $classicEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Windows PowerShell"
        StartTime = $baselineTime
    } -ErrorAction SilentlyContinue
    if ($classicEvents) {
        $classicExport = $classicEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 2000))
            }
        }
        $classicExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "powershell_classic.json")
        Write-Host "    Collected $($classicEvents.Count) classic PS events" -ForegroundColor Green
    } else {
        Write-Host "    No classic PS events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    Classic PS events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Script Block Logging (4104) specifically
Write-Host "  Collecting Script Block events (4104)..." -ForegroundColor White
try {
    $sblEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-PowerShell/Operational"
        Id = 4104
        StartTime = $baselineTime
    } -ErrorAction SilentlyContinue
    if ($sblEvents) {
        $sblExport = $sblEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                Level = $_.Level
                Message = $_.Message
                ProcessId = $_.ProcessId
            }
        }
        $sblExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "scriptblock_4104.json")
        Write-Host "    Collected $($sblEvents.Count) ScriptBlock 4104 events" -ForegroundColor Green
    } else {
        Write-Host "    No ScriptBlock 4104 events" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    ScriptBlock events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Module Logging (4103)
Write-Host "  Collecting Module Logging events (4103)..." -ForegroundColor White
try {
    $mlEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-PowerShell/Operational"
        Id = 4103
        StartTime = $baselineTime
    } -ErrorAction SilentlyContinue
    if ($mlEvents) {
        $mlExport = $mlEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 2000))
                ProcessId = $_.ProcessId
            }
        }
        $mlExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "module_4103.json")
        Write-Host "    Collected $($mlEvents.Count) Module 4103 events" -ForegroundColor Green
    } else {
        Write-Host "    No Module 4103 events" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    Module events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect Sysmon events
Write-Host "  Collecting Sysmon events..." -ForegroundColor White
try {
    $sysmonEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-Sysmon/Operational"
        StartTime = $baselineTime
    } -MaxEvents 200 -ErrorAction SilentlyContinue
    if ($sysmonEvents) {
        $sysmonExport = $sysmonEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                LevelDisplayName = $_.LevelDisplayName
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 3000))
                ProcessId = $_.ProcessId
            }
        }
        $sysmonExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "sysmon.json")
        Write-Host "    Collected $($sysmonEvents.Count) Sysmon events" -ForegroundColor Green
    } else {
        Write-Host "    No Sysmon events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    Sysmon events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# Collect System events (service state changes - for logging gap detection)
Write-Host "  Collecting System events (7036)..." -ForegroundColor White
try {
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName = "System"
        Id = 7036
        StartTime = $baselineTime
    } -MaxEvents 50 -ErrorAction SilentlyContinue
    if ($sysEvents) {
        $sysExport = $sysEvents | ForEach-Object {
            @{
                RecordId = $_.RecordId
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("o")
                Id = $_.Id
                Message = $_.Message.Substring(0, [Math]::Min($_.Message.Length, 1000))
            }
        }
        $sysExport | ConvertTo-Json -Depth 3 | Out-File -Encoding utf8 (Join-Path $runDir "system_7036.json")
        Write-Host "    Collected $($sysEvents.Count) System 7036 events" -ForegroundColor Green
    } else {
        Write-Host "    No System 7036 events in window" -ForegroundColor DarkYellow
    }
} catch {
    Write-Host "    System events: FAILED - $($_.Exception.Message)" -ForegroundColor Red
}

# ============================================================
# PHASE 5B: GROUP C - SENSOR COMPARISON
# ============================================================
Write-Host "`n=== PHASE 5B: GROUP C - SENSOR COMPARISON ===" -ForegroundColor Yellow

# C01: Which sensors see a benign Get-Process?
Write-Host "  Running C01: Sensor visibility for Get-Process..." -ForegroundColor White
$c01Start = Get-Date
try {
    $c01Procs = Get-Process | Select-Object -First 5 Name, Id, CPU
    Start-Sleep -Seconds 1
    $c01End = Get-Date
    $c01_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $c01Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $c01_4103 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4103; StartTime = $c01Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $c01_sysmon = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; StartTime = $c01Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $c01_sensors = @{
        scriptblock_4104 = if ($c01_4104) { $c01_4104.Count } else { 0 }
        module_4103 = if ($c01_4103) { $c01_4103.Count } else { 0 }
        sysmon = if ($c01_sysmon) { $c01_sysmon.Count } else { 0 }
    }
    $results += @{ test_id = "C01"; name = "Sensor visibility: Get-Process"; status = "passed"; output = ($c01_sensors | ConvertTo-Json -Compress); start = $c01Start.ToString("o"); end = $c01End.ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C01: PASSED (4104=$($c01_sensors.scriptblock_4104), 4103=$($c01_sensors.module_4103), sysmon=$($c01_sensors.sysmon))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "C01"; name = "Sensor visibility: Get-Process"; status = "failed"; error = $_.Exception.Message; start = $c01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C01: FAILED" -ForegroundColor Red
}

# C02: Which sensors see Add-Type compilation?
Write-Host "  Running C02: Sensor visibility for Add-Type..." -ForegroundColor White
$c02Start = Get-Date
try {
    $c02Code = @"
using System;
public class SensorTestC02 {
    public static string Hello() { return "sensor_test_c02"; }
}
"@
    Add-Type -TypeDefinition $c02Code -Language CSharp
    $c02Result = [SensorTestC02]::Hello()
    Start-Sleep -Seconds 1
    $c02End = Get-Date
    $c02_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $c02Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c02_4103 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4103; StartTime = $c02Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c02_sysmon = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; StartTime = $c02Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c02_4688 = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $c02Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c02_sensors = @{
        scriptblock_4104 = if ($c02_4104) { $c02_4104.Count } else { 0 }
        module_4103 = if ($c02_4103) { $c02_4103.Count } else { 0 }
        sysmon = if ($c02_sysmon) { $c02_sysmon.Count } else { 0 }
        security_4688 = if ($c02_4688) { $c02_4688.Count } else { 0 }
    }
    $results += @{ test_id = "C02"; name = "Sensor visibility: Add-Type"; status = "passed"; output = ($c02_sensors | ConvertTo-Json -Compress); start = $c02Start.ToString("o"); end = $c02End.ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C02: PASSED (4104=$($c02_sensors.scriptblock_4104), 4103=$($c02_sensors.module_4103), sysmon=$($c02_sensors.sysmon), 4688=$($c02_sensors.security_4688))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "C02"; name = "Sensor visibility: Add-Type"; status = "failed"; error = $_.Exception.Message; start = $c02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C02: FAILED" -ForegroundColor Red
}

# C03: Which sensors see process launch?
Write-Host "  Running C03: Sensor visibility for process launch..." -ForegroundColor White
$c03Start = Get-Date
try {
    $c03p = Start-Process cmd -ArgumentList "/c echo sensor_test_c03" -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    Stop-Process $c03p -Force -ErrorAction SilentlyContinue
    $c03End = Get-Date
    $c03_sysmon = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; StartTime = $c03Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c03_4688 = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $c03Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c03_sensors = @{
        sysmon = if ($c03_sysmon) { $c03_sysmon.Count } else { 0 }
        security_4688 = if ($c03_4688) { $c03_4688.Count } else { 0 }
    }
    $results += @{ test_id = "C03"; name = "Sensor visibility: process launch"; status = "passed"; output = ($c03_sensors | ConvertTo-Json -Compress); start = $c03Start.ToString("o"); end = $c03End.ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C03: PASSED (sysmon=$($c03_sensors.sysmon), 4688=$($c03_sensors.security_4688))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "C03"; name = "Sensor visibility: process launch"; status = "failed"; error = $_.Exception.Message; start = $c03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C03: FAILED" -ForegroundColor Red
}

# C04: Which sensors see file creation?
Write-Host "  Running C04: Sensor visibility for file creation..." -ForegroundColor White
$c04Start = Get-Date
try {
    $c04File = "C:\temp\amsi_test\sensor_test_c04.txt"
    New-Item -Path "C:\temp\amsi_test" -ItemType Directory -Force | Out-Null
    "sensor test c04 $(Get-Date)" | Out-File -Encoding utf8 $c04File
    Start-Sleep -Seconds 1
    Remove-Item $c04File -Force -ErrorAction SilentlyContinue
    $c04End = Get-Date
    $c04_sysmon = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; StartTime = $c04Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c04_sensors = @{
        sysmon = if ($c04_sysmon) { $c04_sysmon.Count } else { 0 }
    }
    $results += @{ test_id = "C04"; name = "Sensor visibility: file creation"; status = "passed"; output = ($c04_sensors | ConvertTo-Json -Compress); start = $c04Start.ToString("o"); end = $c04End.ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C04: PASSED (sysmon=$($c04_sensors.sysmon))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "C04"; name = "Sensor visibility: file creation"; status = "failed"; error = $_.Exception.Message; start = $c04Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_c_sensor"; safety = "benign" }
    Write-Host "    C04: FAILED" -ForegroundColor Red
}

# C05: Which sensors see suspicious string in script block?
Write-Host "  Running C05: Sensor visibility for suspicious strings..." -ForegroundColor White
$c05Start = Get-Date
try {
    $c05Strings = "AmsiScanBuffer VirtualProtect GetProcAddress NtProtectVirtualMemory"
    $c05Count = ($c05Strings -split ' ').Count
    Start-Sleep -Seconds 1
    $c05End = Get-Date
    $c05_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $c05Start } -MaxEvents 10 -ErrorAction SilentlyContinue
    $c05_defender = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; StartTime = $c05Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $c05_sensors = @{
        scriptblock_4104 = if ($c05_4104) { $c05_4104.Count } else { 0 }
        defender = if ($c05_defender) { $c05_defender.Count } else { 0 }
    }
    $results += @{ test_id = "C05"; name = "Sensor visibility: suspicious strings"; status = "passed"; output = ($c05_sensors | ConvertTo-Json -Compress); start = $c05Start.ToString("o"); end = $c05End.ToString("o"); category = "group_c_sensor"; safety = "simulation" }
    Write-Host "    C05: PASSED (4104=$($c05_sensors.scriptblock_4104), defender=$($c05_sensors.defender))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "C05"; name = "Sensor visibility: suspicious strings"; status = "failed"; error = $_.Exception.Message; start = $c05Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_c_sensor"; safety = "simulation" }
    Write-Host "    C05: FAILED" -ForegroundColor Red
}

# ============================================================
# PHASE 5C: GROUP D - DETECTION LOGIC COMPARISON
# ============================================================
Write-Host "`n=== PHASE 5C: GROUP D - DETECTION LOGIC ===" -ForegroundColor Yellow

# D01: String-match detection vs behavioral detection
Write-Host "  Running D01: String-match vs behavioral detection..." -ForegroundColor White
$d01Start = Get-Date
try {
    $d01StringHits = 0
    $d01Keywords = @("AmsiScanBuffer", "VirtualProtect", "GetProcAddress", "amsiInitFailed", "AmsiUtils")
    foreach ($kw in $d01Keywords) {
        $d01StringHits++
    }
    Start-Sleep -Seconds 1
    $d01End = Get-Date
    $d01_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $d01Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d01_defender = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; StartTime = $d01Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d01_result = @{
        string_keywords = $d01Keywords.Count
        scriptblock_logged = if ($d01_4104) { $true } else { $false }
        defender_triggered = if ($d01_defender) { $true } else { $false }
    }
    $results += @{ test_id = "D01"; name = "String-match vs behavioral"; status = "passed"; output = ($d01_result | ConvertTo-Json -Compress); start = $d01Start.ToString("o"); end = $d01End.ToString("o"); category = "group_d_detection"; safety = "simulation" }
    Write-Host "    D01: PASSED (keywords=$($d01Keywords.Count), SBL=$($d01_result.scriptblock_logged), Defender=$($d01_result.defender_triggered))" -ForegroundColor Green
} catch {
    $results += @{ test_id = "D01"; name = "String-match vs behavioral"; status = "failed"; error = $_.Exception.Message; start = $d01Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_d_detection"; safety = "simulation" }
    Write-Host "    D01: FAILED" -ForegroundColor Red
}

# D02: Single-source vs multi-source detection
Write-Host "  Running D02: Single-source vs multi-source..." -ForegroundColor White
$d02Start = Get-Date
try {
    $d02Code = @"
using System;
public class DetLogicD02 {
    public static string Run() { return "detection_logic_d02"; }
}
"@
    Add-Type -TypeDefinition $d02Code -Language CSharp
    $d02Out = [DetLogicD02]::Run()
    Start-Sleep -Seconds 1
    $d02End = Get-Date
    $d02_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $d02Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d02_4103 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4103; StartTime = $d02Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d02_4688 = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $d02Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d02_sysmon = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; StartTime = $d02Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d02_sources = @{
        scriptblock_4104 = if ($d02_4104) { $d02_4104.Count } else { 0 }
        module_4103 = if ($d02_4103) { $d02_4103.Count } else { 0 }
        security_4688 = if ($d02_4688) { $d02_4688.Count } else { 0 }
        sysmon = if ($d02_sysmon) { $d02_sysmon.Count } else { 0 }
        total_sources = 0
    }
    if ($d02_sources.scriptblock_4104 -gt 0) { $d02_sources.total_sources++ }
    if ($d02_sources.module_4103 -gt 0) { $d02_sources.total_sources++ }
    if ($d02_sources.security_4688 -gt 0) { $d02_sources.total_sources++ }
    if ($d02_sources.sysmon -gt 0) { $d02_sources.total_sources++ }
    $results += @{ test_id = "D02"; name = "Single vs multi-source"; status = "passed"; output = ($d02_sources | ConvertTo-Json -Compress); start = $d02Start.ToString("o"); end = $d02End.ToString("o"); category = "group_d_detection"; safety = "benign" }
    Write-Host "    D02: PASSED ($($d02_sources.total_sources) sources detected event)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "D02"; name = "Single vs multi-source"; status = "failed"; error = $_.Exception.Message; start = $d02Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_d_detection"; safety = "benign" }
    Write-Host "    D02: FAILED" -ForegroundColor Red
}

# D03: Detection latency measurement
Write-Host "  Running D03: Detection latency..." -ForegroundColor White
$d03Start = Get-Date
try {
    $d03Strings = "AmsiScanBuffer VirtualProtect NtProtectVirtualMemory"
    $d03ActionTime = Get-Date
    Start-Sleep -Milliseconds 500
    $d03CheckTime = Get-Date
    $d03_4104 = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $d03Start } -MaxEvents 5 -ErrorAction SilentlyContinue
    $d03Latency = if ($d03_4104) {
        $firstEvent = $d03_4104 | Sort-Object TimeCreated | Select-Object -First 1
        [math]::Round(($firstEvent.TimeCreated - $d03ActionTime).TotalMilliseconds)
    } else { -1 }
    $results += @{ test_id = "D03"; name = "Detection latency"; status = "passed"; output = "latency_ms=$d03Latency"; start = $d03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_d_detection"; safety = "simulation" }
    Write-Host "    D03: PASSED (latency=${d03Latency}ms)" -ForegroundColor Green
} catch {
    $results += @{ test_id = "D03"; name = "Detection latency"; status = "failed"; error = $_.Exception.Message; start = $d03Start.ToString("o"); end = (Get-Date).ToString("o"); category = "group_d_detection"; safety = "simulation" }
    Write-Host "    D03: FAILED" -ForegroundColor Red
}

# ============================================================
# PHASE 5D: GROUP E - ABLATION STUDY
# ============================================================
Write-Host "`n=== PHASE 5D: GROUP E - ABLATION STUDY ===" -ForegroundColor Yellow

# E01-E05: Measure detection with each sensor independently
$ablationSensors = @(
    @{ id = "E01"; name = "Ablation: ScriptBlock only"; sensor = "scriptblock_4104"; logName = "Microsoft-Windows-PowerShell/Operational"; eventId = 4104 },
    @{ id = "E02"; name = "Ablation: Module only"; sensor = "module_4103"; logName = "Microsoft-Windows-PowerShell/Operational"; eventId = 4103 },
    @{ id = "E03"; name = "Ablation: Security 4688 only"; sensor = "security_4688"; logName = "Security"; eventId = 4688 },
    @{ id = "E04"; name = "Ablation: Sysmon only"; sensor = "sysmon"; logName = "Microsoft-Windows-Sysmon/Operational"; eventId = $null },
    @{ id = "E05"; name = "Ablation: Defender only"; sensor = "defender"; logName = "Microsoft-Windows-Windows Defender/Operational"; eventId = $null }
)

foreach ($ab in $ablationSensors) {
    Write-Host "  Running $($ab.id): $($ab.name)..." -ForegroundColor White
    $abStart = Get-Date
    try {
        $abStrings = "AmsiScanBuffer VirtualProtect GetProcAddress kernel32"
        $abP = Start-Process cmd -ArgumentList "/c echo ablation_$($ab.id)" -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 2
        Stop-Process $abP -Force -ErrorAction SilentlyContinue
        $abEnd = Get-Date

        $abFilterHash = @{ LogName = $ab.logName; StartTime = $abStart }
        if ($ab.eventId) { $abFilterHash.Id = $ab.eventId }
        $abEvents = Get-WinEvent -FilterHashtable $abFilterHash -MaxEvents 20 -ErrorAction SilentlyContinue
        $abCount = if ($abEvents) { $abEvents.Count } else { 0 }

        $results += @{
            test_id = $ab.id
            name = $ab.name
            status = "passed"
            output = "$($ab.sensor)_events=$abCount"
            start = $abStart.ToString("o")
            end = $abEnd.ToString("o")
            category = "group_e_ablation"
            safety = "simulation"
            sensor_count = $abCount
        }
        Write-Host "    $($ab.id): PASSED ($($ab.sensor)=$abCount events)" -ForegroundColor Green
    } catch {
        $results += @{ test_id = $ab.id; name = $ab.name; status = "failed"; error = $_.Exception.Message; start = $abStart.ToString("o"); end = (Get-Date).ToString("o"); category = "group_e_ablation"; safety = "simulation" }
        Write-Host "    $($ab.id): FAILED - $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ============================================================
# PHASE 6: RESULTS SUMMARY
# ============================================================
Write-Host "`n=== PHASE 6: RESULTS SUMMARY ===" -ForegroundColor Yellow

$summary = @{
    run_id = $runId
    start_time = $startTime.ToUniversalTime().ToString("o")
    end_time = (Get-Date).ToUniversalTime().ToString("o")
    duration_seconds = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1)
    total_tests = $results.Count
    passed = ($results | Where-Object { $_.status -eq "passed" }).Count
    failed = ($results | Where-Object { $_.status -eq "failed" }).Count
    test_results = $results
    output_directory = $runDir
    files_created = (Get-ChildItem $runDir -File).Name
}

$summaryPath = Join-Path $runDir "run_summary.json"
$summary | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 $summaryPath

Write-Host ""
Write-Host "  Total tests: $($summary.total_tests)" -ForegroundColor White
Write-Host "  Passed: $($summary.passed)" -ForegroundColor Green
Write-Host "  Failed: $($summary.failed)" -ForegroundColor $(if ($summary.failed -gt 0) { "Red" } else { "Green" })
Write-Host "  Duration: $($summary.duration_seconds)s" -ForegroundColor White
Write-Host ""
Write-Host "  Output directory: $runDir" -ForegroundColor Cyan
Write-Host "  Files created:" -ForegroundColor White
Get-ChildItem $runDir -File | ForEach-Object { Write-Host "    - $($_.Name) ($([math]::Round($_.Length/1KB, 1)) KB)" }
Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host " FULL LAB RUN COMPLETE" -ForegroundColor Cyan
Write-Host " Copy $runDir to your local machine for analysis" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
