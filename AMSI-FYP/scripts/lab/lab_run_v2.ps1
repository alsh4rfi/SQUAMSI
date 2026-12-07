<#
.SYNOPSIS
    AMSI Research & Evaluation Platform - lab collection harness, version 2.

.DESCRIPTION
    Runs the same 23 safe experiments as full_lab_run.ps1 (IDs A01..E05) and fixes the
    collection defects found in the 2026-11-23 audit:

      R-01  Telemetry is harvested ONCE, AFTER every group has run (v1 harvested before
            Groups C-E, so they had no saved events).
      R-07  Each keyword scenario is compiled as its OWN script block inside the test
            window, so Script Block Logging writes a 4104 that falls inside the window.
            (v1 assigned strings inside the already-running script: no new 4104.)
      R-13  Every sensor query records ok / empty / error in sensor_query_status.json,
            so "zero events" and "query failed" can be told apart.
      R-15  Event messages are saved in full (v1 cut them at 2,000 characters).
      R-16  All timestamps are written in UTC.

    SAFETY. This script does not modify, patch or disable AMSI, Defender, event logging or
    any other security control. It does not touch amsi.dll. The only memory operations are
    on a 4 KB private data page that is never executed. Keyword scenarios contain names as
    inert string literals; if AMSI or Defender blocks one, that is the defence working and
    the block is recorded as an observation.

    Run on the isolated lab VM only, from an elevated Windows PowerShell 5.1 console.

.PARAMETER OutputRoot
    Directory under which run_<yyyyMMdd_HHmmss> is created.

.PARAMETER SettleSeconds
    Pause after each experiment so its events are flushed before the next one starts.

.EXAMPLE
    powershell.exe -NoProfile -File .\lab_run_v2.ps1 -OutputRoot C:\amsi-research-output
    Then copy the run_* directory into results\amsi-research-output\ and use
    System Settings > Ingest new lab runs (or: python -m arp ingest).
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = 'C:\amsi-research-output',
    [ValidateRange(1, 30)][int]$SettleSeconds = 2
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$HarnessVersion = 2

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run from an elevated console: the Security and Sysmon logs cannot be read otherwise.' }

function Get-UtcStamp { (Get-Date).ToUniversalTime().ToString('o') }

$runId = 'run_' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
$runDir = Join-Path $OutputRoot $runId
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$runStart = Get-UtcStamp
Write-Host "AMSI research harness v$HarnessVersion  ->  $runDir" -ForegroundColor Cyan

function Save-Json($Object, [string]$Name, [int]$Depth = 6) {
    $Object | ConvertTo-Json -Depth $Depth | Out-File -Encoding utf8 (Join-Path $runDir $Name)
}

# ---------------------------------------------------------------- preflight
$channels = @(
    'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Security',
    'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'System', 'Application'
)
$channelInfo = @{}
foreach ($ch in $channels) {
    try { $l = Get-WinEvent -ListLog $ch -ErrorAction Stop; $channelInfo[$ch] = @{ enabled = [bool]$l.IsEnabled; records = $l.RecordCount } }
    catch { $channelInfo[$ch] = @{ enabled = $false; records = $null; error = $_.Exception.Message } }
}
$etw = @{}
$providers = (logman query providers) -join "`n"
foreach ($p in 'Microsoft-Antimalware-Scan-Interface', 'Microsoft-Windows-PowerShell', 'Microsoft-Windows-Kernel-Audit-API-Calls') { $etw[$p] = $providers.Contains($p) }

$mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
$sysmonSvc = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue | Select-Object -First 1
$sblKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$mlKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
function Get-RegFlag([string]$Key, [string]$Name) {
    try { [bool]((Get-ItemProperty -Path $Key -Name $Name -ErrorAction Stop).$Name) } catch { $false }
}
$os = Get-CimInstance Win32_OperatingSystem
$preflight = [ordered]@{
    run_id = $runId; harness_version = $HarnessVersion; timestamp_utc = Get-UtcStamp
    hostname = $env:COMPUTERNAME; os_caption = $os.Caption; os_build = $os.BuildNumber; os_version = $os.Version
    architecture = $env:PROCESSOR_ARCHITECTURE; ps_version = $PSVersionTable.PSVersion.ToString(); ps_edition = $PSVersionTable.PSEdition
    is_admin = $isAdmin
    defender_realtime = if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $null }
    defender_signature_version = if ($mp) { $mp.AntivirusSignatureVersion } else { $null }
    defender_engine_version = if ($mp) { $mp.AMEngineVersion } else { $null }
    defender_tamper_protection = if ($mp) { [bool]$mp.IsTamperProtected } else { $null }
    sysmon_installed = [bool]$sysmonSvc; sysmon_status = if ($sysmonSvc) { $sysmonSvc.Status.ToString() } else { $null }
    scriptblock_logging = Get-RegFlag $sblKey 'EnableScriptBlockLogging'
    module_logging = Get-RegFlag $mlKey 'EnableModuleLogging'
    process_cmdline_auditing = Get-RegFlag $cmdKey 'ProcessCreationIncludeCmdLine_Enabled'
    event_channels = $channelInfo; etw_providers = $etw
    timezone = (Get-TimeZone).Id; utc_offset = (Get-TimeZone).GetUtcOffset((Get-Date)).ToString()
    harness_pid = $PID
}
Save-Json $preflight 'preflight.json'
Write-Host ("  preflight: SBL={0} ModuleLog={1} Sysmon={2} Defender-RT={3} 4688-cmdline={4}" -f $preflight.scriptblock_logging, $preflight.module_logging, $preflight.sysmon_installed, $preflight.defender_realtime, $preflight.process_cmdline_auditing)

Start-Sleep -Seconds 1
$baseline = Get-Date       # collection window starts here, before the first experiment

# ---------------------------------------------------------------- experiment runner
$results = New-Object System.Collections.ArrayList
function Invoke-Experiment {
    param([string]$Id, [string]$Name, [string]$Category, [string]$Safety, [scriptblock]$Action)
    $start = Get-UtcStamp
    $status = 'passed'; $output = $null; $err = $null
    try { $output = & $Action } catch { $status = 'failed'; $err = $_.Exception.Message }
    $end = Get-UtcStamp
    $entry = [ordered]@{ test_id = $Id; name = $Name; category = $Category; safety = $Safety; status = $status; start = $start; end = $end }
    if ($null -ne $output) { $entry.output = [string]$output }
    if ($err) { $entry.error = $err }
    [void]$results.Add($entry)
    Write-Host ("  {0}  {1,-7} {2}" -f $Id, $status, $Name) -ForegroundColor $(if ($status -eq 'passed') { 'Green' } else { 'Red' })
    Start-Sleep -Seconds $SettleSeconds
}

# A keyword scenario is compiled as a new script block so that a 4104 is written now.
# The text is inert: it assigns string literals to a variable and returns a count.
# If AMSI/Defender refuses to compile it, that refusal is the observation.
function Invoke-InertKeywordBlock([string[]]$Keywords, [string]$Tag) {
    $literal = ($Keywords | ForEach-Object { "'" + $_ + "'" }) -join ', '
    $text = "# AMSI research harness - inert string literals only ($Tag)`n`$inert = @($literal); `$inert.Count"
    try { $n = & ([scriptblock]::Create($text)); return "keywords=$n;blocked=false" }
    catch { return "keywords=$($Keywords.Count);blocked=true;reason=" + ($_.Exception.Message -replace '\s+', ' ').Substring(0, [Math]::Min(160, $_.Exception.Message.Length)) }
}

$memAlloc = @'
using System; using System.Runtime.InteropServices;
public class ArpMemTest_{0} {{
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p);
    [DllImport("kernel32.dll")] public static extern bool VirtualFree(IntPtr a, uint s, uint t);
    public static string Test() {{
        IntPtr mem = VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04);
        if (mem == IntPtr.Zero) return "allocation_failed";
        Marshal.WriteByte(mem, 0x41); byte b = Marshal.ReadByte(mem); VirtualFree(mem, 0, 0x8000);
        return "allocated_and_freed_byte=" + b;
    }}
}}
'@
# Dummy 4 KB private DATA page: allocated read-write, protection changed and restored, freed.
# Holds one data byte, is never executed, and is unrelated to any loaded module.
$memProtect = @'
using System; using System.Runtime.InteropServices;
public class ArpProtectTest_{0} {{
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr a, uint s, uint t, uint p);
    [DllImport("kernel32.dll")] public static extern bool VirtualProtect(IntPtr a, uint s, uint n, out uint o);
    [DllImport("kernel32.dll")] public static extern bool VirtualFree(IntPtr a, uint s, uint t);
    public static string Test() {{
        IntPtr mem = VirtualAlloc(IntPtr.Zero, 4096, 0x1000, 0x04);
        if (mem == IntPtr.Zero) return "alloc_failed";
        Marshal.WriteByte(mem, 0x42); uint old;
        bool changed = VirtualProtect(mem, 4096, 0x40, out old);
        string r = "vp_called=" + changed + ",old_protect=" + old;
        VirtualProtect(mem, 4096, old, out old); VirtualFree(mem, 0, 0x8000);
        return r;
    }}
}}
'@
$tag = $runId -replace '[^0-9]', ''

Write-Host "`nGroup A - baseline controls" -ForegroundColor Yellow
Invoke-Experiment 'A01' 'Benign PowerShell' 'group_a_baseline' 'benign' { $null = Get-Date; $null = Get-Process | Select-Object -First 3 Name, Id; 'ok' }
Invoke-Experiment 'A02' 'Arithmetic script' 'group_a_baseline' 'benign' { $s = & ([scriptblock]::Create('(1..100 | ForEach-Object { $_ * 2 } | Measure-Object -Sum).Sum')); "sum=$s" }
Invoke-Experiment 'A03' 'Process launch/close' 'group_a_baseline' 'benign' { $p = Start-Process notepad.exe -PassThru; Start-Sleep -Seconds 2; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "child_pid=$($p.Id)" }
Invoke-Experiment 'A04' 'Benign memory alloc/free' 'group_a_baseline' 'benign' { Add-Type -TypeDefinition ($memAlloc -f $tag) -Language CSharp; Invoke-Expression "[ArpMemTest_$tag]::Test()" }
Invoke-Experiment 'A05' 'File I/O' 'group_a_baseline' 'benign' { $f = Join-Path $env:TEMP "arp_$tag.txt"; 'research harness test file' | Out-File $f; $c = Get-Content $f; Remove-Item $f -Force; "read_chars=$($c.Length)" }

Write-Host "`nGroup B - suspicious-behaviour simulations" -ForegroundColor Yellow
Invoke-Experiment 'B01' 'Inert suspicious strings' 'group_b_suspicious' 'simulation' { Invoke-InertKeywordBlock @('VirtualProtect', 'GetProcAddress', 'AmsiScanBuffer', 'LoadLibrary', 'VirtualAlloc', 'NtProtectVirtualMemory') 'B01' }
Invoke-Experiment 'B02' 'VirtualProtect on dummy region' 'group_b_suspicious' 'simulation' { Add-Type -TypeDefinition ($memProtect -f $tag) -Language CSharp; Invoke-Expression "[ArpProtectTest_$tag]::Test()" }
Invoke-Experiment 'B03' 'Synthetic event injection' 'group_b_suspicious' 'simulation' {
    $syn = [ordered]@{ event_id = "synthetic_$([guid]::NewGuid())"; timestamp_utc = Get-UtcStamp; source = 'synthetic_injection'; event_code = 4104
        description = 'Simulated script block with suspicious content: [SYNTHETIC] AmsiScanBuffer reference'; is_synthetic = $true; test_id = 'B03' }
    Save-Json $syn 'synthetic_events.json'; 'written synthetic_events.json (file only; no event log is written)' }
Invoke-Experiment 'B04' 'Logging gap simulation' 'group_b_suspicious' 'simulation' {
    $a = (Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId; Start-Sleep -Seconds 3
    $b = (Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId; "pre=$a,post=$b (no service or log is stopped)" }
Invoke-Experiment 'B05' 'AMSI keywords as strings' 'group_b_suspicious' 'simulation' { Invoke-InertKeywordBlock @('AmsiInitialize', 'AmsiOpenSession', 'AmsiScanBuffer', 'AmsiScanString', 'AmsiCloseSession', 'AmsiUninitialize', 'amsiInitFailed', 'AmsiUtils', 'SetValue', 'NonPublic', 'Static') 'B05' }

Write-Host "`nGroup C - telemetry-source comparisons" -ForegroundColor Yellow
Invoke-Experiment 'C01' 'Sensor visibility: Get-Process' 'group_c_sensor' 'benign' { $n = & ([scriptblock]::Create('(Get-Process | Select-Object -First 5).Count')); "processes=$n" }
Invoke-Experiment 'C02' 'Sensor visibility: Add-Type' 'group_c_sensor' 'benign' { Add-Type -TypeDefinition "public class ArpC02_$tag { public static string Hello() { return `"sensor_test_c02`"; } }" -Language CSharp; Invoke-Expression "[ArpC02_$tag]::Hello()" }
Invoke-Experiment 'C03' 'Sensor visibility: process launch' 'group_c_sensor' 'benign' { $p = Start-Process cmd.exe -ArgumentList '/c', 'echo sensor_test_c03' -PassThru -WindowStyle Hidden; Start-Sleep -Seconds 1; "child_pid=$($p.Id)" }
Invoke-Experiment 'C04' 'Sensor visibility: file creation' 'group_c_sensor' 'benign' { $f = Join-Path $env:TEMP "arp_c04_$tag.txt"; 'c04' | Out-File $f; Remove-Item $f -Force; 'file_created_and_removed' }
Invoke-Experiment 'C05' 'Sensor visibility: suspicious strings' 'group_c_sensor' 'simulation' { Invoke-InertKeywordBlock @('AmsiScanBuffer', 'VirtualProtect', 'GetProcAddress', 'NtProtectVirtualMemory') 'C05' }

Write-Host "`nGroup D - detection logic comparisons" -ForegroundColor Yellow
Invoke-Experiment 'D01' 'String-match vs behavioral' 'group_d_detection' 'simulation' { Invoke-InertKeywordBlock @('AmsiScanBuffer', 'VirtualProtect', 'GetProcAddress', 'amsiInitFailed', 'AmsiUtils') 'D01' }
Invoke-Experiment 'D02' 'Single vs multi-source' 'group_d_detection' 'benign' { Add-Type -TypeDefinition "public class ArpD02_$tag { public static string Run() { return `"detection_logic_d02`"; } }" -Language CSharp; Invoke-Expression "[ArpD02_$tag]::Run()" }
Invoke-Experiment 'D03' 'Detection latency' 'group_d_detection' 'simulation' { Invoke-InertKeywordBlock @('AmsiScanBuffer', 'VirtualProtect', 'NtProtectVirtualMemory') 'D03' }

Write-Host "`nGroup E - single-channel visibility probes (ablation is computed in analysis)" -ForegroundColor Yellow
$probes = [ordered]@{ E01 = 'ScriptBlock only'; E02 = 'Module only'; E03 = 'Security 4688 only'; E04 = 'Sysmon only'; E05 = 'Defender only' }
foreach ($id in $probes.Keys) {
    Invoke-Experiment $id "Ablation: $($probes[$id])" 'group_e_ablation' 'simulation' {
        $k = Invoke-InertKeywordBlock @('AmsiScanBuffer', 'VirtualProtect', 'GetProcAddress', 'kernel32') $id
        $p = Start-Process cmd.exe -ArgumentList '/c', "echo ablation_$id" -PassThru -WindowStyle Hidden; Start-Sleep -Seconds 1
        "$k;child_pid=$($p.Id)" }
}

# ---------------------------------------------------------------- collection (after ALL groups)
Write-Host "`nCollecting telemetry since $($baseline.ToUniversalTime().ToString('o'))" -ForegroundColor Yellow
Start-Sleep -Seconds 3
$queryStatus = [ordered]@{}
function Export-Channel {
    param([string]$Sensor, [string]$LogName, [string]$File, [int[]]$Ids)
    $filter = @{ LogName = $LogName; StartTime = $baseline }
    if ($Ids) { $filter.Id = $Ids }
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
        $export = $events | ForEach-Object { [ordered]@{ RecordId = $_.RecordId; Id = $_.Id; TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
                Level = [int]$_.Level; LevelDisplayName = $_.LevelDisplayName; ProcessId = $_.ProcessId; Message = [string]$_.Message; Xml = $_.ToXml() } }
        ConvertTo-Json -InputObject @($export) -Depth 4 | Out-File -Encoding utf8 (Join-Path $runDir $File)
        $queryStatus[$Sensor] = @{ status = 'ok'; count = $events.Count; file = $File; error = $null }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            '[]' | Out-File -Encoding utf8 (Join-Path $runDir $File)
            $queryStatus[$Sensor] = @{ status = 'empty'; count = 0; file = $File; error = $null }
        } else { $queryStatus[$Sensor] = @{ status = 'error'; count = 0; file = $null; error = $_.Exception.Message } }
    }
    Write-Host ("  {0,-10} {1,-6} {2}" -f $Sensor, $queryStatus[$Sensor].status, $queryStatus[$Sensor].count)
}
Export-Channel 'ps_4104' 'Microsoft-Windows-PowerShell/Operational' 'scriptblock_4104.json' @(4104)
Export-Channel 'ps_4103' 'Microsoft-Windows-PowerShell/Operational' 'module_4103.json' @(4103)
Export-Channel 'ps_aux' 'Windows PowerShell' 'powershell_classic.json' @(800)
Export-Channel 'sec_4688' 'Security' 'security_4688.json' @(4688)
Export-Channel 'sysmon' 'Microsoft-Windows-Sysmon/Operational' 'sysmon.json' $null
Export-Channel 'defender' 'Microsoft-Windows-Windows Defender/Operational' 'defender_operational.json' $null
Export-Channel 'system' 'System' 'system_events.json' @(7036, 7040)
$queryStatus['etw_amsi'] = @{ status = 'not_attempted'; count = 0; file = $null; error = 'No ETW trace session is opened by this harness.' }
$queryStatus['etw_kernel'] = @{ status = 'not_attempted'; count = 0; file = $null; error = 'No ETW trace session is opened by this harness.' }
Save-Json $queryStatus 'sensor_query_status.json'

# ---------------------------------------------------------------- summary
$runEnd = Get-UtcStamp
$failed = @($results | Where-Object { $_.status -ne 'passed' }).Count
$summary = [ordered]@{
    run_id = $runId; harness_version = $HarnessVersion; start_time = $runStart; end_time = $runEnd
    duration_seconds = [math]::Round(((Get-Date).ToUniversalTime() - [datetime]::Parse($runStart).ToUniversalTime()).TotalSeconds, 1)
    total_tests = $results.Count; passed = $results.Count - $failed; failed = $failed
    output_directory = $runDir; collection_baseline_utc = $baseline.ToUniversalTime().ToString('o')
    files_created = @(Get-ChildItem $runDir -File | Sort-Object Name | ForEach-Object { $_.Name })
    test_results = @($results)
}
Save-Json $summary 'run_summary.json' 6
Write-Host "`n$($summary.passed)/$($summary.total_tests) experiments ran without error. 'Passed' means the test ran; detection is assessed by the platform." -ForegroundColor Cyan
Write-Host "Copy $runDir into results\amsi-research-output\ and ingest it." -ForegroundColor Cyan
