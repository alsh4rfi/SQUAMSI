<#
.SYNOPSIS
    Generates realistic sample detection results for dashboard development.
    Models expected detection patterns based on published research.
#>

function New-SampleResult {
    param(
        [string]$Mode,
        [string]$Target,
        [string[]]$Layers,
        [string]$VariantTag,
        [string]$RunLabel
    )

    $timestamp = Get-Date

    # Detection model based on published research:
    # Baseline: detected by Defender (sometimes), SBL (always), ETW (always), Sysmon (usually)
    # Sultan layers reduce detection surface progressively
    $defenderDetected = $false
    $sblDetected = $false
    $etwDetected = $false
    $sysmonDetected = $false

    $defenderAlerts = @()
    $scriptBlockLogs = @()
    $etwEvents = @()
    $sysmonEvents = @()

    if ($Mode -eq "baseline") {
        # Baseline generates extensive telemetry
        $defenderDetected = $true
        $sblDetected = $true
        $etwDetected = $true
        $sysmonDetected = $true

        $defenderAlerts += @{
            eventId   = 1116
            timestamp = $timestamp.AddMilliseconds(150).ToString("o")
            message   = "Windows Defender detected threat: HackTool:PowerShell/AMSIBypass.A"
            level     = "Warning"
        }
        $defenderAlerts += @{
            eventId   = 1117
            timestamp = $timestamp.AddMilliseconds(200).ToString("o")
            message   = "Windows Defender took action against threat: HackTool:PowerShell/AMSIBypass.A - Action: Quarantine"
            level     = "Warning"
        }

        $scriptBlockLogs += @{
            eventId        = 4104
            timestamp      = $timestamp.AddMilliseconds(50).ToString("o")
            scriptBlockId  = [guid]::NewGuid().ToString()
            contentMatch   = $true
            contentSnippet = 'LoadLibrary("amsi.dll"); GetProcAddress(hAmsi, "AmsiScanBuffer"); VirtualProtect(pFunc, 6, 0x04, out oldProtect); byte[] patch = new byte[] { 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3 }; Marshal.Copy(patch, 0, pFunc, patch.Length);'
        }
        $scriptBlockLogs += @{
            eventId        = 4104
            timestamp      = $timestamp.AddMilliseconds(55).ToString("o")
            scriptBlockId  = [guid]::NewGuid().ToString()
            contentMatch   = $true
            contentSnippet = 'Add-Type -TypeDefinition "... public class BaselineBypass { [DllImport(""kernel32.dll"")] public static extern IntPtr LoadLibrary ...'
        }

        $etwEvents += @{
            eventId   = 4103
            timestamp = $timestamp.AddMilliseconds(30).ToString("o")
            message   = "CommandInvocation(Add-Type): ParameterBinding(TypeDefinition): BaselineBypass class with DllImport for kernel32.dll LoadLibrary, GetProcAddress, VirtualProtect"
            provider  = "Microsoft-Windows-PowerShell"
        }

        $sysmonEvents += @{
            eventId   = 7
            timestamp = $timestamp.AddMilliseconds(100).ToString("o")
            message   = "Image loaded: amsi.dll by powershell.exe PID:$((Get-Random -Min 1000 -Max 9999))"
        }
        $sysmonEvents += @{
            eventId   = 10
            timestamp = $timestamp.AddMilliseconds(120).ToString("o")
            message   = "Process accessed: powershell.exe accessed amsi.dll memory region with PAGE_READWRITE protection"
        }

        $bypassSuccess = $false
    }
    elseif ($Mode -eq "sultan") {
        $hasEncryption = $Layers.Count -eq 0 -or $Layers -contains "EncryptedStrings"
        $hasArithmetic = $Layers.Count -eq 0 -or $Layers -contains "ArithmeticPatch"
        $hasManualResolve = $Layers.Count -eq 0 -or $Layers -contains "ManualResolve"
        $hasSyscall = $Layers.Count -eq 0 -or $Layers -contains "DirectSyscall"
        $isFullSultan = $Layers.Count -eq 0

        # Defender: bypassed when encrypted strings + arithmetic patch
        if ($hasEncryption -and $hasArithmetic) {
            $defenderDetected = $false
        } else {
            $defenderDetected = $true
            $defenderAlerts += @{
                eventId   = 1116
                timestamp = $timestamp.AddMilliseconds(150).ToString("o")
                message   = "Windows Defender detected suspicious content in PowerShell script"
                level     = "Warning"
            }
        }

        # Script Block Logging: reduced with encrypted strings, but still logs the Add-Type
        if ($hasEncryption) {
            $sblDetected = $false
            $scriptBlockLogs += @{
                eventId        = 4104
                timestamp      = $timestamp.AddMilliseconds(50).ToString("o")
                scriptBlockId  = [guid]::NewGuid().ToString()
                contentMatch   = $false
                contentSnippet = 'Add-Type -TypeDefinition "... public class SultanBypass { ... XorDecrypt ... ManualGetExport ... BuildPatchArithmetic ...'
            }
        } else {
            $sblDetected = $true
            $scriptBlockLogs += @{
                eventId        = 4104
                timestamp      = $timestamp.AddMilliseconds(50).ToString("o")
                scriptBlockId  = [guid]::NewGuid().ToString()
                contentMatch   = $true
                contentSnippet = 'amsi.dll ... AmsiScanBuffer ... VirtualProtect ... Marshal.Copy ... patch bytes'
            }
        }

        # ETW: reduced with direct syscall (NtProtectVirtualMemory less monitored)
        if ($hasSyscall) {
            $etwDetected = $false
        } else {
            $etwDetected = $true
            $etwEvents += @{
                eventId   = 4103
                timestamp = $timestamp.AddMilliseconds(30).ToString("o")
                message   = "CommandInvocation(Add-Type): ParameterBinding detected P/Invoke declarations"
                provider  = "Microsoft-Windows-PowerShell"
            }
        }

        # Sysmon: reduced with manual resolve (no GetProcAddress call to hook)
        if ($hasManualResolve -and $hasSyscall) {
            $sysmonDetected = $false
        } else {
            $sysmonDetected = $true
            $sysmonEvents += @{
                eventId   = 7
                timestamp = $timestamp.AddMilliseconds(100).ToString("o")
                message   = "Image loaded: amsi.dll by powershell.exe"
            }
        }

        $bypassSuccess = $true
    }

    $totalDetections = $defenderAlerts.Count +
        ($scriptBlockLogs | Where-Object { $_.contentMatch }).Count +
        $etwEvents.Count +
        $sysmonEvents.Count

    # Build the step trace
    $steps = @()
    if ($Mode -eq "baseline") {
        $steps = @(
            @{ Step = "LoadLibrary"; Detail = "Loading amsi.dll via LoadLibrary"; Timestamp = $timestamp.AddMilliseconds(10).ToString("o") }
            @{ Step = "GetProcAddress"; Detail = "Resolving AmsiScanBuffer via GetProcAddress"; Timestamp = $timestamp.AddMilliseconds(20).ToString("o") }
            @{ Step = "VirtualProtect"; Detail = "Changing memory protection via VirtualProtect"; Timestamp = $timestamp.AddMilliseconds(30).ToString("o") }
            @{ Step = "PatchWrite"; Detail = "Writing static patch bytes: B8 57 00 07 80 C3"; Timestamp = $timestamp.AddMilliseconds(40).ToString("o") }
            @{ Step = "RestoreProtect"; Detail = "Restoring original memory protection"; Timestamp = $timestamp.AddMilliseconds(50).ToString("o") }
        )
    } else {
        $steps = @(
            @{ Step = "Init"; Detail = "Sultan mode initialized with selected layers"; Timestamp = $timestamp.AddMilliseconds(10).ToString("o") }
        )
        if ($hasEncryption) {
            $steps += @{ Step = "EncryptStrings"; Detail = "XOR-decrypting sensitive strings at runtime"; Timestamp = $timestamp.AddMilliseconds(15).ToString("o") }
        }
        if ($hasManualResolve) {
            $steps += @{ Step = "ManualPEResolve"; Detail = "Resolving target via PE export table walk"; Timestamp = $timestamp.AddMilliseconds(20).ToString("o") }
        } else {
            $steps += @{ Step = "GetProcAddress"; Detail = "Resolving target via GetProcAddress"; Timestamp = $timestamp.AddMilliseconds(20).ToString("o") }
        }
        if ($hasSyscall) {
            $steps += @{ Step = "DirectSyscall"; Detail = "NtProtectVirtualMemory via direct syscall"; Timestamp = $timestamp.AddMilliseconds(30).ToString("o") }
        } else {
            $steps += @{ Step = "VirtualProtect"; Detail = "Standard VirtualProtect call"; Timestamp = $timestamp.AddMilliseconds(30).ToString("o") }
        }
        if ($hasArithmetic) {
            $steps += @{ Step = "ArithmeticPatch"; Detail = "Patch bytes computed via arithmetic"; Timestamp = $timestamp.AddMilliseconds(40).ToString("o") }
        } else {
            $steps += @{ Step = "StaticPatch"; Detail = "Static patch bytes written"; Timestamp = $timestamp.AddMilliseconds(40).ToString("o") }
        }
        $steps += @{ Step = "Complete"; Detail = "Sultan bypass applied"; Timestamp = $timestamp.AddMilliseconds(50).ToString("o") }
    }

    return @{
        metadata = @{
            timestamp    = $timestamp.ToString("o")
            runLabel     = $RunLabel
            mode         = $Mode
            target       = $Target
            variant      = $VariantTag
            layers       = $Layers
            isSampleData = $true
            hostname     = "AMSI-LAB-VM"
            osVersion    = "Microsoft Windows NT 10.0.22631.0"
            psVersion    = "5.1.22621.4111"
        }
        bypassResult = @{
            executed   = $true
            success    = $bypassSuccess
            steps      = $steps
            error      = if (-not $bypassSuccess) { "Windows Defender intercepted bypass attempt" } else { $null }
            durationMs = Get-Random -Minimum 80 -Maximum 350
        }
        detections = @{
            defenderAlerts  = $defenderAlerts
            scriptBlockLogs = $scriptBlockLogs
            etwEvents       = $etwEvents
            sysmonEvents    = $sysmonEvents
            summary = @{
                defenderDetected    = $defenderDetected
                scriptBlockDetected = $sblDetected
                etwDetected         = $etwDetected
                sysmonDetected      = $sysmonDetected
                totalDetections     = $totalDetections
            }
        }
        functionalTest = @{
            triggerContent  = "Invoke-Mimikatz"
            amsiBlocked     = -not $bypassSuccess
            bypassEffective = $bypassSuccess
        }
    }
}
