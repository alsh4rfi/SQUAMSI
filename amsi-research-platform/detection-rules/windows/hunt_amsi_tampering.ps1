<#
.SYNOPSIS
    Hunting queries for AMSI tampering indicators on Windows.

.DESCRIPTION
    Collects evidence from PowerShell Script Block Logging (Event 4104),
    Defender Antivirus events (1116, 1117, 5001), and Sysmon (Event 1, 7, 10)
    to identify potential AMSI bypass or tampering activity.

    This script is READ-ONLY. It queries event logs and outputs findings
    as structured objects. It does not modify system configuration.

.NOTES
    Requires: PowerShell 5.1+, administrative privileges for some event logs.
    Event IDs used:
      - 4104: PowerShell Script Block Logging
      - 4103: PowerShell Module Logging
      - 1116: Defender detection event
      - 1117: Defender action event
      - 5001: Defender real-time protection state change
      - Sysmon 1: Process creation
      - Sysmon 7: Image loaded
      - Sysmon 10: Process access
#>

[CmdletBinding()]
param(
    [int]$HoursBack = 24,
    [string]$OutputPath = ""
)

$ErrorActionPreference = 'Continue'
$startTime = (Get-Date).AddHours(-$HoursBack)

$findings = @()

# --- Hunt 1: Script Block Logging for suspicious AMSI keywords ---
Write-Host "[*] Hunting Script Block Logging (Event 4104) for AMSI keywords..." -ForegroundColor Cyan

$suspiciousPatterns = @(
    'AmsiScanBuffer',
    'AmsiInitialize',
    'amsiInitFailed',
    'AmsiUtils',
    'VirtualProtect',
    'GetProcAddress',
    'System.Runtime.InteropServices.Marshal',
    'WriteByte',
    'Copy\(\[',
    'amsi\.dll'
)

try {
    $scriptBlocks = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-PowerShell/Operational'
        Id        = 4104
        StartTime = $startTime
    } -ErrorAction SilentlyContinue

    if ($scriptBlocks) {
        foreach ($event in $scriptBlocks) {
            $content = $event.Properties[2].Value
            foreach ($pattern in $suspiciousPatterns) {
                if ($content -match $pattern) {
                    $findings += [PSCustomObject]@{
                        Hunt       = 'ScriptBlock_AMSI_Keywords'
                        EventID    = 4104
                        TimeCreated = $event.TimeCreated
                        ProcessId  = $event.Properties[4].Value
                        Pattern    = $pattern
                        Snippet    = $content.Substring(0, [Math]::Min(200, $content.Length))
                        Severity   = 'High'
                    }
                    break
                }
            }
        }
        Write-Host "  Found $($findings.Count) matching script blocks." -ForegroundColor Yellow
    } else {
        Write-Host "  No Event 4104 records in the last $HoursBack hours." -ForegroundColor Gray
    }
} catch {
    Write-Host "  Could not query PowerShell Operational log: $_" -ForegroundColor Red
}

# --- Hunt 2: Module Logging for Add-Type with suspicious signatures ---
Write-Host "[*] Hunting Module Logging (Event 4103) for Add-Type P/Invoke..." -ForegroundColor Cyan

try {
    $moduleEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-PowerShell/Operational'
        Id        = 4103
        StartTime = $startTime
    } -ErrorAction SilentlyContinue

    if ($moduleEvents) {
        foreach ($event in $moduleEvents) {
            $payload = $event.Properties[2].Value
            if ($payload -match 'DllImport.*kernel32' -or
                $payload -match 'VirtualProtect|VirtualAlloc|GetProcAddress') {
                $findings += [PSCustomObject]@{
                    Hunt       = 'ModuleLog_PInvoke'
                    EventID    = 4103
                    TimeCreated = $event.TimeCreated
                    ProcessId  = ''
                    Pattern    = 'DllImport/API reference'
                    Snippet    = $payload.Substring(0, [Math]::Min(200, $payload.Length))
                    Severity   = 'Medium'
                }
            }
        }
    }
} catch {
    Write-Host "  Could not query Module Logging: $_" -ForegroundColor Red
}

# --- Hunt 3: Defender detection/action events ---
Write-Host "[*] Hunting Defender events (1116, 1117, 5001)..." -ForegroundColor Cyan

try {
    $defenderEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Windows Defender/Operational'
        Id        = 1116, 1117, 5001
        StartTime = $startTime
    } -ErrorAction SilentlyContinue

    if ($defenderEvents) {
        foreach ($event in $defenderEvents) {
            $findings += [PSCustomObject]@{
                Hunt       = 'Defender_Detection'
                EventID    = $event.Id
                TimeCreated = $event.TimeCreated
                ProcessId  = ''
                Pattern    = "Defender Event $($event.Id)"
                Snippet    = $event.Message.Substring(0, [Math]::Min(300, $event.Message.Length))
                Severity   = if ($event.Id -eq 5001) { 'Critical' } else { 'High' }
            }
        }
        Write-Host "  Found $($defenderEvents.Count) Defender events." -ForegroundColor Yellow
    } else {
        Write-Host "  No Defender detection events in the last $HoursBack hours." -ForegroundColor Gray
    }
} catch {
    Write-Host "  Could not query Defender log: $_" -ForegroundColor Red
}

# --- Hunt 4: Sysmon process access to amsi.dll (Event 10) ---
Write-Host "[*] Hunting Sysmon ProcessAccess (Event 10) for amsi.dll..." -ForegroundColor Cyan

try {
    $sysmonAccess = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Sysmon/Operational'
        Id        = 10
        StartTime = $startTime
    } -ErrorAction SilentlyContinue

    if ($sysmonAccess) {
        foreach ($event in $sysmonAccess) {
            if ($event.Message -match 'amsi\.dll') {
                $findings += [PSCustomObject]@{
                    Hunt       = 'Sysmon_ProcessAccess_AMSI'
                    EventID    = 10
                    TimeCreated = $event.TimeCreated
                    ProcessId  = ''
                    Pattern    = 'amsi.dll in CallTrace'
                    Snippet    = $event.Message.Substring(0, [Math]::Min(300, $event.Message.Length))
                    Severity   = 'High'
                }
            }
        }
    }
} catch {
    Write-Host "  Sysmon not available or Event 10 not configured: $_" -ForegroundColor Gray
}

# --- Hunt 5: AMSI provider registry check ---
Write-Host "[*] Checking AMSI provider registration..." -ForegroundColor Cyan

$amsiProvidersPath = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
if (Test-Path $amsiProvidersPath) {
    $providers = Get-ChildItem $amsiProvidersPath
    Write-Host "  Registered AMSI providers: $($providers.Count)" -ForegroundColor Green
    foreach ($p in $providers) {
        Write-Host "    $($p.PSChildName)" -ForegroundColor White
    }
} else {
    Write-Host "  WARNING: AMSI Providers registry key not found!" -ForegroundColor Red
    $findings += [PSCustomObject]@{
        Hunt       = 'AMSI_Provider_Missing'
        EventID    = 0
        TimeCreated = Get-Date
        ProcessId  = ''
        Pattern    = 'No AMSI providers registered'
        Snippet    = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers not found'
        Severity   = 'Critical'
    }
}

# --- Output ---
Write-Host "`n[*] Total findings: $($findings.Count)" -ForegroundColor Cyan

if ($OutputPath) {
    $findings | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding utf8
    Write-Host "[*] Results saved to $OutputPath" -ForegroundColor Green
} else {
    $findings | Format-Table -AutoSize
}

$findings
