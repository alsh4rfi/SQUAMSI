# Experimental Methodology

## Design Principles

1. **Controlled environment**: All experiments run in a dedicated Windows 11 VM with known configuration
2. **One variable at a time**: Each experiment isolates a single behavioural dimension
3. **Labelled ground truth**: Every event is tagged as positive (suspicious simulation) or negative (benign control)
4. **No working bypasses**: Experiments use safe simulations that reproduce observable characteristics without disabling security
5. **Reproducibility**: Fixed seeds, timestamped runs, recorded configurations, checksummed evidence

## Experiment Groups

### Group A: Baseline Controls
**Purpose**: Establish normal telemetry patterns for benign workloads.

| Test ID | Description | Expected Telemetry |
|---------|-------------|-------------------|
| BEN-001 | Harmless PowerShell: `Get-Process` | Event 4104 (information level) |
| BEN-002 | Normal file I/O in test directory | Sysmon Event 11 |
| BEN-003 | Defender quick scan (no threats) | Defender Event 1001 |
| BEN-004 | Application launch via Explorer | Sysmon Event 1 |
| BEN-005 | Standard module import | Event 4103 (information level) |
| BEN-006 | AD cmdlet usage | Event 4104 (information level) |

### Group B: Suspicious-Behaviour Simulations
**Purpose**: Reproduce observable characteristics of AMSI-related suspicious behaviour using safe, labelled simulations.

| Test ID | Description | Simulated Behaviour | Expected Telemetry |
|---------|-------------|--------------------|--------------------|
| SIM-001 | Script containing AMSI API names as inert text | String pattern matching | Event 4104 (warning level) |
| SIM-002 | Memory-permission change in disposable test process | VirtualProtect-like call | Sysmon Event 10 |
| SIM-003 | Synthetic Defender detection event | AMSI tampering indicator | Defender Event 1116 |
| SIM-004 | ETW AMSI scan trace | AmsiScanBuffer call observation | ETW AMSI Event 1101 |
| SIM-005 | Add-Type with suspicious string references | Module logging capture | Event 4103 |
| SIM-006 | Script with GetProcAddress/LoadLibrary strings | Additional API name detection | Event 4104 (warning level) |

**Safety**: All SIM-* tests use inert text strings, isolated test processes, and synthetic event injection. No actual AMSI patches are applied.

### Group C: Telemetry-Source Comparisons
**Purpose**: Evaluate per-sensor visibility for the same test cases.

| Comparison | Sensors Included | Metric |
|------------|-----------------|--------|
| C-1 | PowerShell logging only | Detection coverage for Group B |
| C-2 | Defender events only | Detection coverage for Group B |
| C-3 | Sysmon only | Detection coverage for Group B |
| C-4 | ETW only | Detection coverage for Group B |
| C-5 | All sensors combined | Detection coverage for Group B |

**Note**: Unavailable sensors are recorded explicitly, not treated as missed detections.

### Group D: Detection Logic Comparisons
**Purpose**: Compare three detection approaches against the same labelled dataset.

| Rule Type | Description | Expected Properties |
|-----------|-------------|---------------------|
| D-1: Baseline | Single-string match on script block text | High recall, high FP rate |
| D-2: Context-enriched | String match + severity + image name | Moderate recall, lower FP |
| D-3: Multi-source correlation | Cross-source: script block + memory event + process tree | Lower recall, lowest FP |

### Group E: Ablation Analysis
**Purpose**: Remove one defensive signal at a time and measure the impact.

| Ablation | Removed Signal | Measured Impact |
|----------|---------------|-----------------|
| E-1 | Remove PowerShell logging | Change in TP, FP, FN |
| E-2 | Remove Sysmon | Change in TP, FP, FN |
| E-3 | Remove Defender events | Change in TP, FP, FN |
| E-4 | Remove ETW data | Change in TP, FP, FN |
| E-5 | Remove multi-source correlation | Change in TP, FP, FN |

## Statistical Approach

### Definitions
- **TP**: Labelled positive correctly detected
- **FP**: Labelled negative incorrectly flagged
- **TN**: Labelled negative correctly not flagged
- **FN**: Labelled positive not detected

### Metrics
- Precision = TP / (TP + FP); undefined when TP + FP = 0
- Recall = TP / (TP + FN); undefined when TP + FN = 0
- Specificity = TN / (TN + FP); undefined when TN + FP = 0
- F1 = 2 × Precision × Recall / (Precision + Recall); undefined when both are 0
- Accuracy = (TP + TN) / total; undefined when total = 0

### Repeatability
- Experiments run multiple times where feasible
- Random seed documented for any randomised synthetic data
- Each run records: start/end times, environment manifest, test version, rule version, sensor availability, collection status, result files

### Sample Size
- Determined by feasibility and the specific research question
- Limitations documented; no fabricated statistical justification

## Provenance Rules
- Synthetic events carry `is_synthetic: true` and `collection_status: "synthetic"`
- Genuine events carry `collection_status: "collected"`
- The two are never mixed in a single analysis without an explicit provenance filter
