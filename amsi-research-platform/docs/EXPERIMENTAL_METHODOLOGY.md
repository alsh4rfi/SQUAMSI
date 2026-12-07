# Experimental Methodology

## 1. Research Question

Can systematic evaluation of Windows telemetry sources identify optimal detection strategies for AmsiScanBuffer memory patching bypass techniques, and which combination of sensors provides the highest detection coverage?

## 2. Experimental Design

### 2.1 Approach: Controlled Behavioral Simulation

The platform uses **simulation-based testing** rather than executing actual bypass code. Test cases generate telemetry patterns that mimic specific aspects of bypass activity (API string references, compilation chains, memory API mentions) without performing security-impacting operations.

**Rationale:** This approach enables repeatable, safe experimentation that can be conducted in academic environments while producing genuine Windows telemetry for detection analysis.

### 2.2 Experimental Variables

**Independent Variables:**
- Variant profile (A-E): controls which behavioral indicators are active
- Telemetry sensor configuration: which Windows log sources are collected
- Detection rule set: which Sigma rules are applied

**Dependent Variables:**
- Detection rate per sensor
- False positive rate per sensor
- Multi-source correlation effectiveness
- Individual sensor contribution (ablation)

**Controlled Variables:**
- Lab environment (single Windows VM: amsi-lab-vm)
- Windows version and patch level
- Defender configuration
- Sysmon configuration
- Test execution order (sequential within groups)

### 2.3 Test Case Groups

| Group | Tests | Purpose | Ground Truth |
|-------|-------|---------|-------------|
| A: Baseline | A01-A05 | Benign commands establishing FP baseline | Negative |
| B: Suspicious | B01-B05 | AMSI API name references as inert strings | Positive |
| C: Comparison | C01-C05 | Cross-sensor visibility tests | Positive |
| D: Detection | D01-D04 | Detection rule trigger testing | Positive |
| E: Ablation | E01-E04 | Individual sensor contribution measurement | Positive |

### 2.4 Variant Progression

Each variant adds behavioral complexity:

```
A (Baseline) → B (String References) → C (Type Loading) → D (Memory API) → E (Full Ablation)
   benign         + keywords               + compilation        + memory refs       all combined
```

This progression maps to detection tiers: Basic → Contextual → Correlated → Behavioural.

## 3. Data Collection

### 3.1 Telemetry Sources (5 sensors)

| Sensor | Windows Source | Event IDs | Collection Method |
|--------|--------------|-----------|-------------------|
| ScriptBlock-4104 | PowerShell/Operational | 4104 | EventLog query |
| Module-4103 | PowerShell/Operational | 4103 | EventLog query |
| Security-4688 | Security | 4688 | EventLog query |
| Sysmon | Sysmon/Operational | 1, 5, 7, 8, 10 | EventLog query |
| Defender | Defender/Operational | 1116, 1117 | EventLog query |

### 3.2 Collection Protocol

1. **Preflight check** — verify sensor availability and log access
2. **Baseline collection** — capture pre-test event log state
3. **Test execution** — run test cases sequentially with safety checks
4. **Post-test collection** — capture all new events since baseline
5. **Evidence storage** — save JSONL with SHA-256 checksums

### 3.3 Evidence Integrity

- All evidence files stored in append-only JSONL format
- SHA-256 checksums computed at write time and stored in manifests
- Synthetic events tagged with `is_synthetic: true` and `collection_status: "synthetic"`

## 4. Analysis Methods

### 4.1 Detection Metrics

| Metric | Formula | Purpose |
|--------|---------|---------|
| Precision | TP / (TP + FP) | How many alerts are real? |
| Recall | TP / (TP + FN) | What fraction of threats detected? |
| Specificity | TN / (TN + FP) | How well does it ignore benign? |
| F1 Score | 2 * P * R / (P + R) | Balanced precision-recall |
| Accuracy | (TP + TN) / Total | Overall correctness |

### 4.2 Statistical Tests

| Test | Purpose | H0 |
|------|---------|-----|
| Chi-squared | Compare detection rates across sensors | Rates are equal |
| Fisher exact | Pairwise sensor comparison | Odds of detection are equal |
| Wilson CI | Confidence intervals on detection rates | — |
| Cochran's Q | Cross-run consistency | Same detection rate across runs |
| Friedman | Differences across conditions | No difference |
| Jaccard | Sensor overlap measurement | — |
| Cramer's V | Effect size for chi-squared | — |

### 4.3 Ablation Analysis

Measures each sensor's marginal contribution by comparing:
- Full detection (all sensors active, Variant E)
- Per-sensor detection (individual sensors isolated)
- Contribution = fraction of test cases each sensor uniquely detects

## 5. Experimental Runs

| Run | Date | Tests | Duration | Groups | Key Difference |
|-----|------|-------|----------|--------|---------------|
| 1 | 2026-10-26 05:19 | 10 | 27.4s | A, B | Initial run, limited sensors |
| 2 | 2026-10-26 05:35 | 10 | 26.5s | A, B | Added Security 4688 |
| 3 | 2026-10-26 05:43 | 23 | 46.9s | A-E | Full test suite, all sensors |

Run 3 is the primary dataset for all statistical analysis.

## 6. Threats to Validity

### Internal
- Single lab environment may introduce environment-specific artifacts
- Sequential test execution could cause event log pollution between tests
- Simulation-based approach may not capture all real-world telemetry patterns

### External
- Results specific to Windows version and Defender configuration tested
- Different Sysmon configurations would produce different results
- Real bypass techniques may produce different telemetry than simulations

### Construct
- Detection of simulated patterns differs from detection of actual bypass activity
- The gap between simulation and reality is a known limitation documented in KNOWN_LIMITATIONS.md
