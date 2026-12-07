# Results Template

> All values marked `[PENDING]` must be replaced with actual experimental measurements. Do not fill with invented data.

## Table R1: Environment Summary

| Property | Value |
|----------|-------|
| OS Version | [PENDING] |
| OS Build | [PENDING] |
| Defender Version | [PENDING] |
| Defender Sig Version | [PENDING] |
| Sysmon Version | [PENDING] / Not installed |
| PowerShell Version | [PENDING] |
| Script Block Logging | [PENDING] |
| Module Logging | [PENDING] |
| ETW AMSI Provider | [PENDING] |
| Test Date | [PENDING] |

## Table R2: Baseline Control Results (Group A)

| Test ID | Description | Expected Event | Observed Event | Event Count | Status |
|---------|-------------|---------------|----------------|-------------|--------|
| BEN-001 | Get-Process | 4104 (info) | [PENDING] | [PENDING] | [PENDING] |
| BEN-002 | File I/O | Sysmon 11 | [PENDING] | [PENDING] | [PENDING] |
| BEN-003 | Defender scan | Defender 1001 | [PENDING] | [PENDING] | [PENDING] |
| BEN-004 | App launch | Sysmon 1 | [PENDING] | [PENDING] | [PENDING] |
| BEN-005 | Module import | 4103 (info) | [PENDING] | [PENDING] | [PENDING] |

## Table R3: Simulation Results (Group B)

| Test ID | Description | Expected Event | Observed Event | Event Count | Status |
|---------|-------------|---------------|----------------|-------------|--------|
| SIM-001 | AMSI API strings | 4104 (warning) | [PENDING] | [PENDING] | [PENDING] |
| SIM-002 | Memory protection | Sysmon 10 | [PENDING] | [PENDING] | [PENDING] |
| SIM-003 | Defender detection | Defender 1116 | [PENDING] | [PENDING] | [PENDING] |
| SIM-004 | ETW AMSI scan | ETW 1101 | [PENDING] | [PENDING] | [PENDING] |
| SIM-005 | Add-Type strings | 4103 | [PENDING] | [PENDING] | [PENDING] |

## Table R4: Per-Sensor Detection Coverage (Group C)

| Sensor | Tests Visible | Tests Invisible | Coverage % |
|--------|--------------|-----------------|------------|
| PowerShell Logging | [PENDING] | [PENDING] | [PENDING] |
| Defender | [PENDING] | [PENDING] | [PENDING] |
| Sysmon | [PENDING] | [PENDING] | [PENDING] |
| ETW | [PENDING] | [PENDING] | [PENDING] |
| All Combined | [PENDING] | [PENDING] | [PENDING] |

## Table R5: Detection Rule Performance (Group D)

| Rule | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy |
|------|----|----|----|----|-----------|--------|-----|----------|
| D-1: Baseline | [P] | [P] | [P] | [P] | [P] | [P] | [P] | [P] |
| D-2: Context-enriched | [P] | [P] | [P] | [P] | [P] | [P] | [P] | [P] |
| D-3: Multi-source | [P] | [P] | [P] | [P] | [P] | [P] | [P] | [P] |

*[P] = PENDING*

## Table R6: Ablation Analysis (Group E)

| Removed Signal | TP Change | FP Change | FN Change | Coverage Change |
|---------------|-----------|-----------|-----------|-----------------|
| PowerShell logging | [PENDING] | [PENDING] | [PENDING] | [PENDING] |
| Sysmon | [PENDING] | [PENDING] | [PENDING] | [PENDING] |
| Defender events | [PENDING] | [PENDING] | [PENDING] | [PENDING] |
| ETW data | [PENDING] | [PENDING] | [PENDING] | [PENDING] |
| Multi-source correlation | [PENDING] | [PENDING] | [PENDING] | [PENDING] |

## Figure Placeholders

- **Fig R1**: Per-sensor detection coverage bar chart — [PENDING: generate from Table R4]
- **Fig R2**: Detection rule comparison (precision/recall) — [PENDING: generate from Table R5]
- **Fig R3**: Confusion matrices (3× for each rule) — [PENDING: generate from Table R5]
- **Fig R4**: Ablation analysis impact chart — [PENDING: generate from Table R6]
- **Fig R5**: Event timeline for representative SIM-001 test — [PENDING: generate from live data]
- **Fig R6**: Detection latency histogram — [PENDING: generate from timing data]
