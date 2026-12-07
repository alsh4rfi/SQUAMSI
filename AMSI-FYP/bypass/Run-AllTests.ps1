<#
.SYNOPSIS
    Runs the full test campaign: baseline + all ablation variants + full SQUAMSI.
    Use -SampleMode for offline dashboard development.

.PARAMETER SampleMode
    Generate sample results without executing bypasses

.PARAMETER Runs
    Number of runs per variant (default 3 for statistical credibility)
#>
param(
    [switch]$SampleMode,
    [int]$Runs = 3
)

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$harness = Join-Path $scriptRoot "Invoke-TestHarness.ps1"

$variants = @(
    # Evasion layer ablation (AmsiScanBuffer target)
    @{ Mode = "baseline"; Layers = @(); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("EncryptedStrings"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("ArithmeticPatch"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("ManualResolve"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("DirectSyscall"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("EncryptedStrings", "ArithmeticPatch"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("EncryptedStrings", "ManualResolve"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @("DirectSyscall", "ManualResolve"); Target = "AmsiScanBuffer" }
    @{ Mode = "sultan"; Layers = @(); Target = "AmsiScanBuffer" }  # Full SQUAMSI
    # Target function variation (Phase 1: isolate target as independent variable)
    @{ Mode = "baseline"; Layers = @(); Target = "AmsiOpenSession" }
    @{ Mode = "baseline"; Layers = @(); Target = "AmsiInitialize" }
    @{ Mode = "sultan"; Layers = @(); Target = "AmsiOpenSession" }  # Full SQUAMSI
    @{ Mode = "sultan"; Layers = @(); Target = "AmsiInitialize" }   # Full SQUAMSI
)

$total = $variants.Count * $Runs
$current = 0

foreach ($variant in $variants) {
    for ($i = 1; $i -le $Runs; $i++) {
        $current++
        $layerTag = if ($variant.Layers.Count -gt 0) { $variant.Layers -join "+" } elseif ($variant.Mode -eq "sultan") { "full" } else { "" }
        $targetSuffix = ""
        if ($variant.Target -and $variant.Target -ne "AmsiScanBuffer") {
            $targetSuffix = "-$($variant.Target.Replace('Amsi',''))"
        }
        $tag = "$($variant.Mode)$(if ($layerTag) { "-$layerTag" } else { '' })$targetSuffix"
        $label = "${tag}_run-$('{0:D2}' -f $i)"

        Write-Host ""
        Write-Host "[$current/$total] Running: $label" -ForegroundColor Magenta

        # Build a command string so each run launches in its own powershell.exe
        # process. This guarantees a fresh AppDomain (no cached Add-Type) and
        # fresh AMSI state, which the old in-process call did not.
        $cmd = "& '$harness' -Mode '$($variant.Mode)' -RunLabel '$label' -Target '$($variant.Target)'"
        if ($variant.Layers.Count -gt 0) {
            $layerStr = ($variant.Layers | ForEach-Object { "'$_'" }) -join ","
            $cmd += " -Layers @($layerStr)"
        }
        if ($SampleMode) {
            $cmd += " -SampleMode"
        }

        powershell.exe -ExecutionPolicy Bypass -NoProfile -Command $cmd
    }
}

Write-Host ""
Write-Host "============================================" -ForegroundColor Green
Write-Host " All $total test runs complete!" -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Green
