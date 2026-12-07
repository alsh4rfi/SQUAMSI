# Laboratory Setup Guide

## Prerequisites

- Windows 11 VM accessible via RDP (TCP 3389)
- Administrative privileges on the VM
- Internet access for Defender signature updates (can be restricted after setup)

## Step 1: Connect to the VM

```
mstsc /v:<VM_IP>:3389
```
Log in with the provided credentials (stored separately; never committed to this repository).

## Step 2: Run Preflight Script

From an elevated PowerShell prompt on the VM:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\preflight\preflight_check.ps1
```

The script will:
- Report OS version, build, edition, architecture, and hostname
- Check PowerShell version
- Verify administrator privileges
- Check Defender service status and real-time protection
- Report Defender signature and platform versions
- List firewall profiles
- Enumerate available Event Log channels
- Check PowerShell logging configuration (Script Block Logging, Module Logging)
- Check Sysmon installation and configuration
- List available ETW providers
- Report disk space and time synchronisation
- Record installed dependencies

Output is saved to `results/preflight_<timestamp>.json`.

## Step 3: Enable Required Logging

### Script Block Logging (Event 4104)

```powershell
# Verify current state
Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue

# Enable if not already set (requires admin)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
```

### Module Logging (Event 4103)

```powershell
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Name "EnableModuleLogging" -Value 1
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Name "*" -Value "*"
```

### Sysmon (if not installed)

Download Sysmon from the official Sysinternals page and install with a suitable configuration:

```powershell
# Example with SwiftOnSecurity config (verify source before running)
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```

## Step 4: Verify Logging

```powershell
# Test Script Block Logging
powershell -Command "Write-Output 'Logging test'"
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 5 | Format-List

# Test Sysmon
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -ErrorAction SilentlyContinue | Format-List

# Test Defender events
Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 5 | Format-List
```

## Step 5: Copy Project Files to VM

Transfer the `amsi-research-platform` directory to the VM. Use SCP, RDP file copy, or a shared folder.

```powershell
# On VM, verify Python is available
python --version
pip install -r requirements-lock.txt
```

## Step 6: Verify Isolation

```powershell
# Check if VM is directly internet-accessible
Test-NetConnection -ComputerName 8.8.8.8 -Port 443

# List firewall rules
Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' } | Select-Object DisplayName, Direction, Action | Format-Table
```

**Important**: If the VM is internet-accessible, restrict inbound access to only RDP from authorised IPs. Do not expose additional services.

## Step 7: Take Baseline Snapshot (if supported)

Check with the VPS provider whether snapshots are available. If so, create one before running experiments.

```powershell
# This is provider-specific; document the method used
```

## Troubleshooting

See `docs/troubleshooting.md` for common issues.
