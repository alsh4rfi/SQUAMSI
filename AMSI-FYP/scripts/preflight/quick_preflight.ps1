# AMSI Research Platform - Quick Preflight Check
# Run as Administrator on the lab VM
# This script is READ-ONLY - it makes no system changes

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=== AMSI Research Platform - Environment Preflight ===" -ForegroundColor Cyan
Write-Host "Timestamp: $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ')" -ForegroundColor Gray
Write-Host ""

# 1. OS Info
Write-Host "[1] Operating System" -ForegroundColor Yellow
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "  Hostname:      $env:COMPUTERNAME"
Write-Host "  OS:            $($os.Caption)"
Write-Host "  Build:         $($os.BuildNumber)"
Write-Host "  Architecture:  $env:PROCESSOR_ARCHITECTURE"
Write-Host ""

# 2. PowerShell
Write-Host "[2] PowerShell" -ForegroundColor Yellow
Write-Host "  Version:       $($PSVersionTable.PSVersion.ToString())"
Write-Host "  Edition:       $($PSVersionTable.PSEdition)"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "  Admin:         $isAdmin"
Write-Host ""

# 3. Defender
Write-Host "[3] Microsoft Defender" -ForegroundColor Yellow
try {
    $mp = Get-MpComputerStatus
    Write-Host "  RealTime:      $($mp.RealTimeProtectionEnabled)"
    Write-Host "  Signatures:    $($mp.AntivirusSignatureVersion)"
    Write-Host "  Engine:        $($mp.AMEngineVersion)"
    Write-Host "  Platform:      $($mp.AMProductVersion)"
} catch {
    Write-Host "  Status:        UNAVAILABLE"
}
Write-Host ""

# 4. Firewall
Write-Host "[4] Firewall Profiles" -ForegroundColor Yellow
Get-NetFirewallProfile | ForEach-Object {
    Write-Host "  $($_.Name): Enabled=$($_.Enabled)"
}
Write-Host ""

# 5. Sysmon
Write-Host "[5] Sysmon" -ForegroundColor Yellow
$sysmon = Get-Service Sysmon* -ErrorAction SilentlyContinue
if ($sysmon) {
    Write-Host "  Installed:     True"
    Write-Host "  Status:        $($sysmon.Status)"
} else {
    Write-Host "  Installed:     False"
}
Write-Host ""

# 6. Event Log Channels
Write-Host "[6] Relevant Event Log Channels" -ForegroundColor Yellow
$channels = @(
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Security",
    "System",
    "Application"
)
foreach ($ch in $channels) {
    try {
        $log = Get-WinEvent -ListLog $ch -ErrorAction Stop
        Write-Host "  $ch : $($log.RecordCount) events, Enabled=$($log.IsEnabled)"
    } catch {
        Write-Host "  $ch : NOT AVAILABLE"
    }
}
Write-Host ""

# 7. PowerShell Logging Config
Write-Host "[7] PowerShell Logging" -ForegroundColor Yellow
$sbl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
$ml = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue
Write-Host "  ScriptBlockLogging:  $(if ($sbl.EnableScriptBlockLogging) {'Enabled'} else {'Not configured'})"
Write-Host "  ModuleLogging:       $(if ($ml.EnableModuleLogging) {'Enabled'} else {'Not configured'})"
Write-Host ""

# 8. ETW Providers (AMSI-relevant)
Write-Host "[8] Relevant ETW Providers" -ForegroundColor Yellow
$providers = @(
    "Microsoft-Antimalware-Scan-Interface",
    "Microsoft-Windows-PowerShell",
    "Microsoft-Windows-Kernel-Audit-API-Calls",
    "Microsoft-Windows-Sysmon"
)
foreach ($p in $providers) {
    $found = logman query providers 2>$null | Select-String $p
    if ($found) {
        Write-Host "  $p : REGISTERED"
    } else {
        Write-Host "  $p : NOT FOUND"
    }
}
Write-Host ""

# 9. Disk Space
Write-Host "[9] Disk Space" -ForegroundColor Yellow
Get-PSDrive -PSProvider FileSystem | Where-Object Used -gt 0 | ForEach-Object {
    $freeGB = [math]::Round($_.Free / 1GB, 1)
    Write-Host "  $($_.Root) : ${freeGB}GB free"
}
Write-Host ""

# 10. Time Sync
Write-Host "[10] Time Configuration" -ForegroundColor Yellow
Write-Host "  Current UTC:   $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ' ([datetime]::UtcNow))"
Write-Host "  Timezone:      $((Get-TimeZone).DisplayName)"
Write-Host ""

# 11. Python
Write-Host "[11] Python" -ForegroundColor Yellow
try {
    $pyVer = python --version 2>&1
    Write-Host "  $pyVer"
} catch {
    Write-Host "  NOT INSTALLED"
}
Write-Host ""

# 12. Network
Write-Host "[12] Network" -ForegroundColor Yellow
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne "127.0.0.1" | ForEach-Object {
    Write-Host "  $($_.InterfaceAlias): $($_.IPAddress)/$($_.PrefixLength)"
}
Write-Host ""

# 13. SSH Server
Write-Host "[13] OpenSSH Server" -ForegroundColor Yellow
$sshd = Get-Service sshd -ErrorAction SilentlyContinue
if ($sshd) {
    Write-Host "  Status: $($sshd.Status)"
    Write-Host "  StartType: $($sshd.StartType)"
} else {
    $cap = Get-WindowsCapability -Online | Where-Object Name -like "OpenSSH.Server*"
    if ($cap) {
        Write-Host "  Not installed. Capability: $($cap.Name) State=$($cap.State)"
    } else {
        Write-Host "  Not available"
    }
}
Write-Host ""

Write-Host "=== Preflight Complete ===" -ForegroundColor Cyan
