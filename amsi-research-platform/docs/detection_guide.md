# Detection Engineering Guide

## Overview

This guide documents the detection rules, hunting queries, and investigation procedures developed as part of this research project. All rules target observable behaviours associated with AMSI-related suspicious activity.

## Detection Rules

### Rule 1: Suspicious AMSI-Related Script Block

| Property | Value |
|----------|-------|
| **Rule ID** | AMSI-DET-001 |
| **Title** | Suspicious AMSI API References in PowerShell Script Block |
| **Description** | Detects PowerShell script blocks containing references to AMSI-related API names (AmsiScanBuffer, AmsiInitialize, VirtualProtect, GetProcAddress) at warning level |
| **Data Source** | PowerShell Script Block Logging (Event 4104) |
| **Severity** | High |
| **MITRE ATT&CK** | T1562.001 (Disable or Modify Tools) |
| **False Positives** | Authorised red-team scripts; security research tools; legitimate use of VirtualProtect in development |
| **Known Blind Spots** | Does not detect if API names are obfuscated, encoded, or built at runtime; does not fire if Script Block Logging is disabled |
| **Validation Status** | Validated against synthetic positive and negative fixtures |

**Query (PowerShell)**:
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; Level=3} |
  Where-Object { $_.Message -match 'AmsiScanBuffer|AmsiInitialize|VirtualProtect|GetProcAddress|AmsiUtils' }
```

### Rule 2: Context-Enriched AMSI Detection

| Property | Value |
|----------|-------|
| **Rule ID** | AMSI-DET-002 |
| **Title** | AMSI API References with Suspicious Context |
| **Description** | Combines script block text matching with process image and severity for reduced false positives |
| **Data Source** | PowerShell Script Block Logging (Event 4104) |
| **Severity** | High |
| **Additional Conditions** | Image must be `powershell.exe` or `pwsh.exe`; event level must be Warning (3) |
| **False Positives** | Lower than Rule 1; may still fire on authorised tools |
| **Validation Status** | Validated against synthetic fixtures |

### Rule 3: Multi-Source AMSI Correlation

| Property | Value |
|----------|-------|
| **Rule ID** | AMSI-DET-003 |
| **Title** | Correlated AMSI Tampering Indicators Across Sources |
| **Description** | Requires suspicious script block (4104) + memory-protection-change event (Sysmon 10) from related processes within a 10-second window |
| **Data Sources** | PowerShell Script Block Logging, Sysmon |
| **Severity** | Critical |
| **False Positives** | Very low; requires coincidence of two independent indicators |
| **Known Blind Spots** | Requires both Sysmon and PowerShell logging; misses if either is absent |
| **Validation Status** | Validated against synthetic correlated event set |

### Rule 4: Defender AMSI Tampering Detection

| Property | Value |
|----------|-------|
| **Rule ID** | AMSI-DET-004 |
| **Title** | Windows Defender AMSI Tampering Alert |
| **Description** | Detects Defender events indicating AMSI tampering behaviour |
| **Data Source** | Microsoft-Windows-Windows Defender/Operational (Event 1116) |
| **Severity** | Critical |
| **False Positives** | Very low for this specific threat name |
| **Validation Status** | Unvalidated on live system; based on documented Defender event schema |

### Rule 5: Missing Telemetry Detection

| Property | Value |
|----------|-------|
| **Rule ID** | AMSI-DET-005 |
| **Title** | Degraded Telemetry Source Alert |
| **Description** | Detects when an expected telemetry source stops producing events or when logging configuration changes |
| **Data Source** | Collection framework heartbeat |
| **Severity** | Medium |
| **Investigation** | Verify logging configuration; check for service disruption; check for policy changes |
| **Validation Status** | Validated in collection framework |

## Hunting Queries

### Hunt 1: Unusual Memory Protection Changes

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=10} |
  Where-Object { $_.Properties[8].Value -match 'amsi\.dll|clrjit\.dll' } |
  Select-Object TimeCreated, @{N='SourcePID';E={$_.Properties[2].Value}}, @{N='TargetPID';E={$_.Properties[6].Value}}, @{N='GrantedAccess';E={$_.Properties[8].Value}}
```

### Hunt 2: Script Blocks with Multiple Suspicious Indicators

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; Level=3} |
  Where-Object {
    ($_.Message -match 'AmsiScanBuffer|AmsiInitialize') -and
    ($_.Message -match 'VirtualProtect|NtProtectVirtualMemory') -and
    ($_.Message -match 'GetProcAddress|LoadLibrary|GetModuleHandle')
  }
```

### Hunt 3: ETW AMSI Scan Events with Unexpected Results

```powershell
# Requires ETW trace collection; example using logman
# Check for scan results that indicate scanning was bypassed
# Scan result = 0 (AMSI_RESULT_CLEAN) for content that should be flagged
```

## Investigation Procedures

### Triage: Suspicious Script Block Alert

1. **Collect**: Retrieve the full script block text from Event 4104
2. **Context**: Identify the process (PID, image, parent), user, and session
3. **Correlate**: Check Sysmon for process-create (Event 1) and process-access (Event 10) events for the same PID
4. **Timeline**: Build a 60-second timeline around the event
5. **Assess**: Is this authorised testing, a known tool, or unexpected?
6. **Escalate**: If unexpected, check for Defender events (1116, 1117) and ETW traces

### Triage: Multi-Source Correlation Alert

1. **Collect**: Retrieve both the script block event and the Sysmon memory event
2. **Verify**: Confirm the process IDs are related (parent-child or same PID)
3. **Timeline**: Confirm events fall within the correlation window
4. **Assess**: Combined evidence is a stronger indicator; prioritise investigation
5. **Respond**: If confirmed suspicious, isolate the session and preserve evidence

## Mitigation Recommendations

1. **Enable Script Block Logging** on all PowerShell hosts
2. **Deploy Sysmon** with a configuration that monitors process access to `amsi.dll`
3. **Keep Defender signatures current** — Defender detects many known AMSI bypass variants
4. **Enable Constrained Language Mode** via WDAC or AppLocker for non-admin users
5. **Monitor for logging configuration changes** — an attacker may disable logging before attempting a bypass
6. **Use multi-source correlation** — no single sensor catches everything
