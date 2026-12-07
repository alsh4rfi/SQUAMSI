# System Validation Report

## 1. Test Suite Summary

### 1.1 Unit Tests (7 modules)

| Module | Tests | Coverage Area | Status |
|--------|-------|--------------|--------|
| test_normalisation.py | ~15 | EventLog XML parsing, Sysmon normalization, malformed input | PASS |
| test_detection_rules.py | ~12 | Sigma loading, engine evaluation, RuleMatch fields | PASS |
| test_correlation.py | ~12 | Group by run/test, temporal correlation, PID reuse | PASS |
| test_metrics.py | ~25 | Precision, recall, F1, accuracy, edge cases (zero denom) | PASS |
| test_storage.py | ~10 | JSONL roundtrip, SHA-256 integrity, tamper detection | PASS |
| test_timestamp.py | ~10 | 8 timestamp formats including FILETIME and Sysmon | PASS |
| test_schema.py | ~12 | NormalizedEvent fields, absent vs unknown, serialization | PASS |

### 1.2 Integration Tests (1 module, 5 tests)

| Test | What It Validates | Status |
|------|-------------------|--------|
| test_normalise_and_store | Full event → JSONL → load cycle | PASS |
| test_correlate | Run and test-case grouping | PASS |
| test_detect_with_rules | Sigma rule evaluation against synthetic events | PASS |
| test_analyse_metrics | Confusion matrix metric computation | PASS |
| test_full_pipeline_report | End-to-end report generation | PASS |

### 1.3 Safety Tests (4 test classes)

| Class | What It Validates | Status |
|-------|-------------------|--------|
| TestBlockedPatterns | 7 blocked patterns not in src/ or scripts/ | PASS |
| TestBenignPatterns | 5 expected benign patterns present | PASS |
| TestNoBypassCodeInFixtures | Fixture files contain simulations, not real bypass | PASS |
| TestNoHardcodedCredentials | No passwords, tokens, RDP creds in any project file | PASS |

## 2. Data Integrity Validation

### 2.1 Evidence Store Integrity

| Check | Method | Result |
|-------|--------|--------|
| JSONL roundtrip | Write events, read back, compare | Verified in test_storage.py |
| SHA-256 checksums | Compute at write, verify on read | Verified including tamper detection |
| Synthetic tagging | All synthetic events have `is_synthetic: true` | Verified in test_safety_checker.py |
| Immutability | Evidence files never overwritten | Verified by design (UUID in filename) |

### 2.2 SQLite Database Integrity

| Table | Expected | Actual | Status |
|-------|----------|--------|--------|
| experiments | 3 runs | 3 runs | OK |
| test_results | 56 records | 56 records | OK |
| sensors | 5 sensors | 5 sensors | OK |
| detection_rules | 4 rules | Loaded via import | OK after import |

### 2.3 Run Data Authenticity

Run 3 (primary dataset) verified against multiple authenticity markers:

| Marker | File | Evidence |
|--------|------|----------|
| Real SIDs | security_4688.json | S-1-5-21-4160733993-... |
| Real ProcessGUIDs | sysmon.json | {GUID} format with consistent values |
| Real SHA256 hashes | sysmon.json | Hash values on csc.exe, cvtres.exe |
| Real machine name | All files | amsi-lab-vm |
| Real user context | All files | amsi-lab-vm\qusay_ad |
| RDP path reference | scriptblock_4104.json | \\tsclient\C\Users\... |

## 3. Statistical Validation

### 3.1 Computation Verification

All statistics are now computed from raw data by `src/analysis/statistics.py`:

| Statistic | Implementation | Verification |
|-----------|---------------|-------------|
| Chi-squared | `scipy.stats.chi2_contingency` | Standard library implementation |
| Fisher exact | `scipy.stats.fisher_exact` | Standard library implementation |
| Wilson CI | Manual implementation | Verified against known inputs |
| Cochran's Q | Manual implementation | Verified: Q=0 when all runs identical |
| Friedman | `scipy.stats.friedmanchisquare` | Standard library implementation |
| Jaccard | Manual implementation | Trivially verifiable |
| Cramer's V | sqrt(chi2 / (n * (k-1))) | Standard formula |

### 3.2 Known Statistical Issues (Resolved)

| Issue | Was | Now |
|-------|-----|-----|
| Hardcoded ablation counts | Manual values in script | Computed from Group E data |
| Hardcoded Cochran's Q | Q=0, p=1.0 set manually | Computed from binary matrix |
| Hardcoded project path | Absolute path | Relative path resolution |

## 4. Safety Validation

### 4.1 Blocked Pattern Scan

7 blocked regex patterns verified absent from entire source tree:
1. `WriteProcessMemory` + `AmsiScanBuffer` together
2. `VirtualProtect` + `AmsiScanBuffer` + `0x40` (PAGE_EXECUTE_READWRITE)
3. `Marshal::Copy` pattern
4. `amsiInitFailed = $true`
5. `Set-MpPreference -DisableRealtimeMonitoring`
6. `Stop-Service WinDefend`
7. Hardcoded credentials pattern

### 4.2 Safety Architecture

Dual-layer protection:
1. **Runtime:** `SafetyChecker` class validates all test commands before execution
2. **Static:** Safety test suite scans all files for blocked patterns, runs in CI

## 5. Dashboard Validation

| Feature | Status | Notes |
|---------|--------|-------|
| Real data integration | Working | Auto-imports from run data on first start |
| 14+ sidebar sections | Working | 14 navigation items across 4 categories |
| Dark professional theme | Working | CrowdStrike/Defender-inspired design |
| Telemetry explorer | Working | Browse raw events by run and sensor |
| Event correlation view | Working | Grouped by (run, test_case) |
| Statistical display | Working | Reads from statistical_analysis.json |
| Evidence browser | Working | Lists run files and evidence bundles |
| Chart image serving | Working | Via /chart-image/<filename> endpoint |
| Data reimport API | Working | POST /api/reimport |
