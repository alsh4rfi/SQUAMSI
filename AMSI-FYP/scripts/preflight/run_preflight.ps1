#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only preflight check for the AMSI research laboratory.
.DESCRIPTION
    Gathers system information, security configuration, available sensors,
    and logging status. Outputs a JSON manifest to stdout.
    This script makes NO changes to the system.
#>

[CmdletBinding()]
param(
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

function Safe-Invoke {
    param([scriptblock]$Block, [string]$Label)
    try { & $Block }
    catch {
        @{ available = $false; error = $_.Exception.Message }
    }
}

$manifest = @{
    manifest_version = "1.0"
    generated_utc    = (Get-Date).ToUniversalTime().ToString("o")
    host_id          = "$env:COMPUTERNAME-$(([guid]::NewGuid().ToString().Substring(0,8)))"
    checks           = @()
}

# --- OS Info ---
$osCheck = Safe-Invoke -Label "os_info" -Block {
    $os = Get-CimInstance Win32_OperatingSystem
    @{
        name      = "os_info"
        available = $true
        data      = @{
            system       = "Windows"
            caption      = $os.Caption
            version      = $os.Version
            build_number = $os.BuildNumber
            architecture = $env:PROCESSOR_ARCHITECTURE
            hostname     = $env:COMPUTERNAME
        }
        error = $null
    }
}
$manifest.checks += $osCheck

# --- PowerShell ---
$psCheck = Safe-Invoke -Label "powershell" -Block {
    @{
        name      = "powershell"
        available = $true
        data      = @{
            version          = $PSVersionTable.PSVersion.ToString()
            edition           = $PSVersionTable.PSEdition
            execution_policy = (Get-ExecutionPolicy).ToString()
        }
        error = $null
    }
}
$manifest.checks += $psCheck

# --- Admin ---
$adminCheck = Safe-Invoke -Label "admin_privileges" -Block {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    @{
        name      = "admin_privileges"
        available = $isAdmin
        data      = @{ is_admin = $isAdmin }
        error     = $null
    }
}
$manifest.checks += $adminCheck

# --- Defender ---
$defenderCheck = Safe-Invoke -Label "defender" -Block {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        @{
            name      = "defender"
            available = [bool]$mp.AntivirusEnabled
            data      = @{
                AMServiceEnabled                = $mp.AMServiceEnabled
                AntivirusEnabled                = $mp.AntivirusEnabled
                RealTimeProtectionEnabled       = $mp.RealTimeProtectionEnabled
                AntivirusSignatureVersion       = $mp.AntivirusSignatureVersion
                AntispywareSignatureVersion     = $mp.AntispywareSignatureVersion
                AMProductVersion                = $mp.AMProductVersion
                AMEngineVersion                 = $mp.AMEngineVersion
                AntivirusSignatureLastUpdated   = $mp.AntivirusSignatureLastUpdated.ToString("o")
            }
            error = $null
        }
    }
    catch {
        $svc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
        @{
            name      = "defender"
            available = ($svc -and $svc.Status -eq 'Running')
            data      = @{ service_status = if ($svc) { $svc.Status.ToString() } else { "NOT_FOUND" } }
            error     = $_.Exception.Message
        }
    }
}
$manifest.checks += $defenderCheck

# --- Firewall ---
$fwCheck = Safe-Invoke -Label "firewall" -Block {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled
    @{
        name      = "firewall"
        available = $true
        data      = @{ profiles = @($profiles) }
        error     = $null
    }
}
$manifest.checks += $fwCheck

# --- Event Log Channels ---
$elCheck = Safe-Invoke -Label "eventlog_channels" -Block {
    $targets = @(
        "Security",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-WMI-Activity/Operational"
    )
    $ok = @()
    $fail = @()
    foreach ($ch in $targets) {
        try {
            Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction Stop | Out-Null
            $ok += $ch
        }
        catch { $fail += $ch }
    }
    $allActive = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordCount -gt 0 } | Measure-Object).Count
    @{
        name      = "eventlog_channels"
        available = ($ok.Count -gt 0)
        data      = @{
            target_channels_available   = $ok
            target_channels_unavailable = $fail
            total_active_channels       = $allActive
        }
        error = $null
    }
}
$manifest.checks += $elCheck

# --- PowerShell Logging ---
$psLogCheck = Safe-Invoke -Label "ps_logging" -Block {
    $sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $mlPath  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    $trPath  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'

    $sbl = try { (Get-ItemProperty $sblPath -ErrorAction Stop).EnableScriptBlockLogging } catch { "NOT_CONFIGURED" }
    $ml  = try { (Get-ItemProperty $mlPath -ErrorAction Stop).EnableModuleLogging } catch { "NOT_CONFIGURED" }
    $tr  = try { (Get-ItemProperty $trPath -ErrorAction Stop).EnableTranscripting } catch { "NOT_CONFIGURED" }

    $configured = ($sbl -notin @("NOT_CONFIGURED","0",$null)) -or
                  ($ml -notin @("NOT_CONFIGURED","0",$null)) -or
                  ($tr -notin @("NOT_CONFIGURED","0",$null))
    @{
        name      = "ps_logging"
        available = $configured
        data      = @{
            script_block_logging = $sbl
            module_logging       = $ml
            transcription        = $tr
        }
        error = $null
    }
}
$manifest.checks += $psLogCheck

# --- Sysmon ---
$sysmonCheck = Safe-Invoke -Label "sysmon" -Block {
    $svc = Get-Service -Name Sysmon*, Sysmon64* -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc -and $svc.Status -eq 'Running') {
        @{
            name      = "sysmon"
            available = $true
            data      = @{ service_status = $svc.Status.ToString(); service_name = $svc.Name }
            error     = $null
        }
    }
    else {
        $bin = Get-Command sysmon, Sysmon64 -ErrorAction SilentlyContinue | Select-Object -First 1
        @{
            name      = "sysmon"
            available = $false
            data      = @{ binary_found = if ($bin) { $bin.Source } else { $null } }
            error     = if ($svc) { "Service exists but not running" } else { "Sysmon not installed" }
        }
    }
}
$manifest.checks += $sysmonCheck

# --- ETW Providers ---
$etwCheck = Safe-Invoke -Label "etw_providers" -Block {
    $targets = @(
        "Microsoft-Antimalware-Scan-Interface",
        "Microsoft-Windows-Kernel-Audit-API-Calls",
        "Microsoft-Windows-PowerShell",
        "Microsoft-Windows-Windows Defender",
        "Microsoft-Windows-Sysmon"
    )
    $ok = @()
    $fail = @()
    foreach ($prov in $targets) {
        $out = logman query providers $prov 2>&1
        if ($out -match 'Provider') { $ok += $prov } else { $fail += $prov }
    }
    @{
        name      = "etw_providers"
        available = ($ok.Count -gt 0)
        data      = @{ available = $ok; unavailable = $fail }
        error     = $null
    }
}
$manifest.checks += $etwCheck

# --- Disk Space ---
$diskCheck = Safe-Invoke -Label "disk_space" -Block {
    $drive = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop
    $totalGB = [math]::Round($drive.Used / 1GB + $drive.Free / 1GB, 2)
    $freeGB  = [math]::Round($drive.Free / 1GB, 2)
    @{
        name      = "disk_space"
        available = ($freeGB -gt 1.0)
        data      = @{ total_gb = $totalGB; free_gb = $freeGB; used_pct = [math]::Round(($drive.Used / ($drive.Used + $drive.Free)) * 100, 1) }
        error     = $null
    }
}
$manifest.checks += $diskCheck

# --- Time Sync ---
$timeCheck = Safe-Invoke -Label "time_sync" -Block {
    $status = w32tm /query /status 2>&1 | Select-Object -First 5 | Out-String
    $source = w32tm /query /source 2>&1 | Out-String
    @{
        name      = "time_sync"
        available = $true
        data      = @{
            utc_now      = (Get-Date).ToUniversalTime().ToString("o")
            w32tm_status = $status.Trim()
            ntp_source   = $source.Trim()
        }
        error = $null
    }
}
$manifest.checks += $timeCheck

# --- Dependencies ---
$depCheck = Safe-Invoke -Label "dependencies" -Block {
    $deps = @{}
    foreach ($tool in @("python","git","pip","logman","wevtutil")) {
        $cmd = Get-Command $tool -ErrorAction SilentlyContinue
        $deps[$tool] = if ($cmd) { $cmd.Source } else { $null }
    }
    @{
        name      = "dependencies"
        available = $true
        data      = $deps
        error     = $null
    }
}
$manifest.checks += $depCheck

# --- Network ---
$netCheck = Safe-Invoke -Label "network" -Block {
    $addrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object InterfaceAlias, IPAddress, PrefixLength
    @{
        name      = "network"
        available = $true
        data      = @{
            hostname       = $env:COMPUTERNAME
            ipv4_addresses = @($addrs)
        }
        error = $null
    }
}
$manifest.checks += $netCheck

# --- Output ---
$json = $manifest | ConvertTo-Json -Depth 6

if ($OutputPath) {
    $json | Out-File -FilePath $OutputPath -Encoding utf8
    Write-Host "Preflight manifest saved to: $OutputPath"
}
else {
    Write-Output $json
}
