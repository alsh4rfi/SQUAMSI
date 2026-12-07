# Validation Report

> **Status**: Template — placeholders marked with `[PENDING]` require actual experimental results.

## 1. Environment Validation

| Check | Expected | Actual | Status |
|-------|----------|--------|--------|
| OS Version | Windows 11 | [PENDING] | [PENDING] |
| OS Build | 26100+ | [PENDING] | [PENDING] |
| Defender Running | Yes | [PENDING] | [PENDING] |
| Defender Sig Version | Current | [PENDING] | [PENDING] |
| Script Block Logging | Enabled | [PENDING] | [PENDING] |
| Module Logging | Enabled | [PENDING] | [PENDING] |
| Sysmon Installed | Yes | [PENDING] | [PENDING] |
| ETW AMSI Provider | Available | [PENDING] | [PENDING] |
| Admin Privileges | Yes | [PENDING] | [PENDING] |
| Clock Sync | < 1s skew | [PENDING] | [PENDING] |

## 2. Baseline Controls (Group A)

| Test ID | Expected | Observed | Pass/Fail |
|---------|----------|----------|-----------|
| BEN-001 | Event 4104 (info) | [PENDING] | [PENDING] |
| BEN-002 | Sysmon Event 11 | [PENDING] | [PENDING] |
| BEN-003 | Defender Event 1001 | [PENDING] | [PENDING] |
| BEN-004 | Sysmon Event 1 | [PENDING] | [PENDING] |
| BEN-005 | Event 4103 (info) | [PENDING] | [PENDING] |

## 3. Suspicious Simulations (Group B)

| Test ID | Expected Telemetry | Observed | Pass/Fail |
|---------|-------------------|----------|-----------|
| SIM-001 | Event 4104 (warning) | [PENDING] | [PENDING] |
| SIM-002 | Sysmon Event 10 | [PENDING] | [PENDING] |
| SIM-003 | Defender Event 1116 | [PENDING] | [PENDING] |
| SIM-004 | ETW AMSI Event | [PENDING] | [PENDING] |
| SIM-005 | Event 4103 | [PENDING] | [PENDING] |

## 4. Detection Rule Validation

| Rule ID | Positive Matches | Negative Matches (FP) | Status |
|---------|------------------|-----------------------|--------|
| AMSI-DET-001 | [PENDING]/[PENDING] | [PENDING]/[PENDING] | [PENDING] |
| AMSI-DET-002 | [PENDING]/[PENDING] | [PENDING]/[PENDING] | [PENDING] |
| AMSI-DET-003 | [PENDING]/[PENDING] | [PENDING]/[PENDING] | [PENDING] |
| AMSI-DET-004 | [PENDING] | [PENDING] | Unvalidated (requires live Defender) |
| AMSI-DET-005 | [PENDING] | [PENDING] | [PENDING] |

## 5. Metric Calculation Verification

| Test | TP | FP | TN | FN | Expected Precision | Calculated | Match |
|------|----|----|----|----|-------------------|------------|-------|
| Unit test: perfect | 50 | 0 | 50 | 0 | 1.0 | 1.0 | Yes |
| Unit test: mixed | 40 | 10 | 45 | 5 | 0.8 | 0.8 | Yes |
| Unit test: zero-denom | 0 | 0 | 50 | 50 | None | None | Yes |
| Live results | [PENDING] | [PENDING] | [PENDING] | [PENDING] | [PENDING] | [PENDING] | [PENDING] |

## 6. Features Verified on Live System

- [ ] Preflight script runs successfully
- [ ] Event collection from PowerShell Operational log
- [ ] Event collection from Sysmon (if installed)
- [ ] Event collection from Defender Operational log
- [ ] ETW AMSI provider trace collection
- [ ] Baseline control produces expected telemetry
- [ ] Simulation produces observable events
- [ ] Detection rules fire on expected events
- [ ] Analysis pipeline produces correct metrics
- [ ] Charts generated from live data

## 7. Features Tested with Synthetic Data Only

- [x] Event normalisation from XML
- [x] Timestamp parsing and conversion
- [x] Metric calculation formulas
- [x] Correlation engine (process, time-window)
- [x] JSONL storage round-trip
- [x] SQLite metadata operations
- [x] Safety checker (blocked patterns)
- [x] Integration pipeline test

## 8. Outstanding Blockers

| Blocker | Required Action | Owner |
|---------|----------------|-------|
| VM access | Connect via RDP and run preflight | Team |
| Missing documents | Obtain `report_Intoduction.docx` and `Poster Guidelines.docx` | Team |
| Live telemetry | Execute experiments on VM | Team |
| EDR access | Determine if commercial EDR is available | Team + Supervisor |
