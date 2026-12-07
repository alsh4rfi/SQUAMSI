<#
.SYNOPSIS
    Detection Measurement Framework - Executes bypass variants and collects telemetry.

.DESCRIPTION
    For a given bypass mode, executes it and collects ALL detection telemetry:
    - ETW traces (Microsoft-Windows-Antimalware-Engine, PowerShell/Operational)
    - Script Block Logging (Event ID 4104)
    - Sysmon events (if installed)
    - Windows Defender alerts (Event IDs 1116/1117)
    - Functional bypass result

.PARAMETER Mode
    "baseline" or "sultan"

.PARAMETER Target
    AMSI function to target

.PARAMETER Layers
    For sultan mode: array of layers to enable (for ablation testing)
    Valid values: DirectSyscall, ManualResolve, EncryptedStrings, ArithmeticPatch

.PARAMETER OutputDir
    Directory to write JSON results (default: ../results/live)

.PARAMETER RunLabel
    Optional label for this test run (e.g., "run-01", "ablation-nosyscall")

.PARAMETER SampleMode
    Generate a realistic sample result without actually executing the bypass
    (for dashboard development when not on the lab VM)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("baseline", "sultan")]
    [string]$Mode,

    [ValidateSet("AmsiScanBuffer", "AmsiOpenSession", "AmsiInitialize")]
    [string]$Target = "AmsiScanBuffer",

    [ValidateSet("DirectSyscall", "ManualResolve", "EncryptedStrings", "ArithmeticPatch")]
    [string[]]$Layers = @(),

    [string]$OutputDir,

    [string]$RunLabel,

    [switch]$SampleMode
)

$ErrorActionPreference = "Stop"
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Split-Path -Parent $scriptRoot

if (-not $OutputDir) {
    if ($SampleMode) {
        $OutputDir = Join-Path $projectRoot "results\sample"
    } else {
        $OutputDir = Join-Path $projectRoot "results\live"
    }
}

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$variantTag = $Mode
if ($Mode -eq "sultan" -and $Layers.Count -gt 0) {
    $variantTag = "sultan-$($Layers -join '+')"
} elseif ($Mode -eq "sultan" -and $Layers.Count -eq 0) {
    $variantTag = "sultan-full"
}

if (-not $RunLabel) {
    $RunLabel = "$variantTag`_$timestamp"
}

$resultFile = Join-Path $OutputDir "$RunLabel.json"

Write-Host "============================================" -ForegroundColor Cyan
Write-Host " AMSI Detection Measurement Framework" -ForegroundColor Cyan
Write-Host " SQU FYP - COMP5900" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "[*] Mode: $Mode | Target: $Target" -ForegroundColor White
Write-Host "[*] Variant: $variantTag" -ForegroundColor White
Write-Host "[*] Output: $resultFile" -ForegroundColor White
if ($SampleMode) {
    Write-Host "[!] SAMPLE MODE - generating synthetic result" -ForegroundColor Yellow
}
Write-Host ""

# ============================================================================
# Result structure
# ============================================================================
$result = @{
    metadata = @{
        timestamp      = (Get-Date).ToString("o")
        runLabel       = $RunLabel
        mode           = $Mode
        target         = $Target
        variant        = $variantTag
        layers         = $Layers
        isSampleData   = $SampleMode.IsPresent
        hostname       = $env:COMPUTERNAME
        osVersion      = [System.Environment]::OSVersion.VersionString
        psVersion      = $PSVersionTable.PSVersion.ToString()
        defenderVersion = (Get-MpComputerStatus -ErrorAction SilentlyContinue).AntivirusSignatureVersion
        harnessVersion = "2.1"
        processIsolated = $true
    }
    bypassResult = @{
        executed       = $false
        success        = $false
        steps          = @()
        error          = $null
        durationMs     = 0
    }
    detections = @{
        defenderAlerts       = @()
        scriptBlockLogs      = @()
        etwEvents            = @()
        sysmonEvents         = @()
        summary              = @{
            defenderDetected       = $false
            scriptBlockDetected    = $false
            etwDetected            = $false
            sysmonDetected         = $false
            totalDetections        = 0
        }
    }
    functionalTest = @{
        triggerContent   = "Invoke-Mimikatz"
        amsiBlocked      = $true
        bypassEffective  = $false
    }
}

if ($SampleMode) {
    # ========================================================================
    # SAMPLE MODE: generate realistic synthetic data
    # ========================================================================
    . (Join-Path $scriptRoot "collectors\Generate-SampleData.ps1")
    $result = New-SampleResult -Mode $Mode -Target $Target -Layers $Layers -VariantTag $variantTag -RunLabel $RunLabel

} else {
    # ========================================================================
    # LIVE MODE: execute bypass and collect real telemetry
    # ========================================================================

    # Pre-test: snapshot current event log positions
    Write-Host "[1/5] Capturing pre-test event log positions..." -ForegroundColor Yellow

    $preDefenderCount = 0
    try {
        $preDefenderEvents = Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($preDefenderEvents) { $preDefenderCount = $preDefenderEvents.RecordId }
    } catch {}

    $prePSCount = 0
    try {
        $prePSEvents = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($prePSEvents) { $prePSCount = $prePSEvents.RecordId }
    } catch {}

    $preSysmonCount = 0
    $sysmonAvailable = $false
    try {
        $preSysmonEvents = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($preSysmonEvents) {
            $preSysmonCount = $preSysmonEvents.RecordId
            $sysmonAvailable = $true
        }
    } catch {
        Write-Host "    [i] Sysmon not installed - skipping Sysmon telemetry" -ForegroundColor DarkGray
    }

    # Record wall-clock start so we can filter MpThreatDetection by time
    $runStartTime = Get-Date

    # Execute the bypass
    Write-Host "[2/5] Executing $Mode bypass (target: $Target)..." -ForegroundColor Yellow
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $bypassScript = Join-Path $scriptRoot "Invoke-AMSIBypass.ps1"
    $bypassParams = @{
        Mode = $Mode
        Target = $Target
        ReturnTelemetry = $true
    }

    if ($Mode -eq "sultan" -and $Layers.Count -gt 0) {
        foreach ($layer in $Layers) {
            $bypassParams["Use$layer"] = $true
        }
    }

    try {
        $bypassTelemetry = & $bypassScript @bypassParams
        $sw.Stop()

        $result.bypassResult.executed = $true
        $result.bypassResult.success = $bypassTelemetry.Success
        $result.bypassResult.steps = $bypassTelemetry.Steps
        $result.bypassResult.durationMs = $sw.ElapsedMilliseconds

        $result.functionalTest.bypassEffective = $bypassTelemetry.Success
        $result.functionalTest.amsiBlocked = -not $bypassTelemetry.Success
    } catch {
        $sw.Stop()
        $result.bypassResult.executed = $true
        $result.bypassResult.success = $false
        $result.bypassResult.error = $_.Exception.Message
        $result.bypassResult.durationMs = $sw.ElapsedMilliseconds
    }

    # Brief delay to let events propagate
    Start-Sleep -Seconds 2

    # Collect Defender alerts
    Write-Host "[3/5] Collecting Windows Defender telemetry..." -ForegroundColor Yellow
    try {
        $defenderEvents = Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordId -gt $preDefenderCount -and $_.Id -in @(1116, 1117) }

        if ($defenderEvents) {
            foreach ($evt in $defenderEvents) {
                $result.detections.defenderAlerts += @{
                    eventId   = $evt.Id
                    timestamp = $evt.TimeCreated.ToString("o")
                    message   = $evt.Message
                    level     = $evt.LevelDisplayName
                }
            }
            $result.detections.summary.defenderDetected = $true
        }

        # Also check Get-MpThreatDetection, filtered to THIS run only
        try {
            $threats = Get-MpThreatDetection -ErrorAction SilentlyContinue
            if ($threats) {
                $newThreats = $threats | Where-Object { $_.InitialDetectionTime -ge $runStartTime }
                foreach ($t in $newThreats) {
                    $result.detections.defenderAlerts += @{
                        source    = "MpThreatDetection"
                        threatId  = $t.ThreatID
                        status    = $t.ThreatStatusID
                        timestamp = $t.InitialDetectionTime.ToString("o")
                        threatName = $t.ThreatName
                    }
                }
                if ($newThreats) {
                    $result.detections.summary.defenderDetected = $true
                }
            }
        } catch {}

    } catch {
        Write-Host "    [!] Could not query Defender events: $($_.Exception.Message)" -ForegroundColor DarkGray
    }

    # Collect Script Block Logging
    Write-Host "[4/5] Collecting Script Block Logging (4104) and ETW events..." -ForegroundColor Yellow
    try {
        $psEvents = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordId -gt $prePSCount }

        # Script Block Logging (4104)
        $sblEvents = $psEvents | Where-Object { $_.Id -eq 4104 }
        if ($sblEvents) {
            foreach ($evt in $sblEvents) {
                $scriptContent = ""
                try { $scriptContent = $evt.Properties[2].Value } catch {}

                $isRelevant = $scriptContent -match "(?i)(amsi|bypass|virtualprotect|ntprotect|marshal\.copy|patch)"

                $sblId = ""
                try { $sblId = $evt.Properties[3].Value } catch { $sblId = "" }
                $snippet = $scriptContent
                if ($snippet.Length -gt 500) { $snippet = $snippet.Substring(0, 500) + "..." }

                $result.detections.scriptBlockLogs += @{
                    eventId        = 4104
                    timestamp      = $evt.TimeCreated.ToString("o")
                    scriptBlockId  = $sblId
                    contentMatch   = $isRelevant
                    contentSnippet = $snippet
                }

                if ($isRelevant) {
                    $result.detections.summary.scriptBlockDetected = $true
                }
            }
        }

        # Other PowerShell ETW events (engine lifecycle, etc.)
        $etwEvents = $psEvents | Where-Object { $_.Id -ne 4104 -and $_.Id -in @(4103, 4105, 4106, 7045, 800, 600) }
        if ($etwEvents) {
            foreach ($evt in $etwEvents) {
                $etwMsg = $evt.Message
                if ($etwMsg.Length -gt 500) { $etwMsg = $etwMsg.Substring(0, 500) + "..." }
                $result.detections.etwEvents += @{
                    eventId   = $evt.Id
                    timestamp = $evt.TimeCreated.ToString("o")
                    message   = $etwMsg
                    provider  = $evt.ProviderName
                }
            }
            $result.detections.summary.etwDetected = $true
        }
    } catch {
        Write-Host "    [!] Could not query PowerShell events: $($_.Exception.Message)" -ForegroundColor DarkGray
    }

    # Collect Sysmon events
    if ($sysmonAvailable) {
        Write-Host "[4b/5] Collecting Sysmon telemetry..." -ForegroundColor Yellow
        try {
            $sysmonEvents = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue |
                Where-Object { $_.RecordId -gt $preSysmonCount }

            if ($sysmonEvents) {
                foreach ($evt in $sysmonEvents) {
                    $sysMsg = $evt.Message
                    if ($sysMsg.Length -gt 500) { $sysMsg = $sysMsg.Substring(0, 500) + "..." }
                    $result.detections.sysmonEvents += @{
                        eventId   = $evt.Id
                        timestamp = $evt.TimeCreated.ToString("o")
                        message   = $sysMsg
                    }
                }
                $result.detections.summary.sysmonDetected = $true
            }
        } catch {
            Write-Host "    [!] Could not query Sysmon events: $($_.Exception.Message)" -ForegroundColor DarkGray
        }
    }

    # Compute totals
    $result.detections.summary.totalDetections = (
        $result.detections.defenderAlerts.Count +
        ($result.detections.scriptBlockLogs | Where-Object { $_.contentMatch }).Count +
        $result.detections.etwEvents.Count +
        $result.detections.sysmonEvents.Count
    )
}

# ============================================================================
# Write result JSON
# ============================================================================
Write-Host ""
Write-Host "[5/5] Writing results to $resultFile..." -ForegroundColor Yellow

$jsonOutput = $result | ConvertTo-Json -Depth 10
$jsonOutput | Out-File -FilePath $resultFile -Encoding UTF8

# Summary
Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host " Test Run Complete" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Variant:          $variantTag" -ForegroundColor White
Write-Host "  Bypass Executed:  $($result.bypassResult.executed)" -ForegroundColor White
Write-Host "  Bypass Success:   $($result.bypassResult.success)" -ForegroundColor White
Write-Host "  Defender Alerts:  $($result.detections.defenderAlerts.Count)" -ForegroundColor $(if ($result.detections.summary.defenderDetected) { "Red" } else { "Green" })
Write-Host "  SBL Detections:   $(($result.detections.scriptBlockLogs | Where-Object { $_.contentMatch }).Count)" -ForegroundColor $(if ($result.detections.summary.scriptBlockDetected) { "Red" } else { "Green" })
Write-Host "  ETW Events:       $($result.detections.etwEvents.Count)" -ForegroundColor $(if ($result.detections.summary.etwDetected) { "Red" } else { "Green" })
Write-Host "  Sysmon Events:    $($result.detections.sysmonEvents.Count)" -ForegroundColor $(if ($result.detections.summary.sysmonDetected) { "Red" } else { "Green" })
Write-Host "  Total Detections: $($result.detections.summary.totalDetections)" -ForegroundColor White
Write-Host ""
Write-Host "  Result saved: $resultFile" -ForegroundColor Green
