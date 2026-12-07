# Statistical Validation Framework

## Overview

This document describes each statistical test used in the AMSI Research Platform, its assumptions, null hypothesis, interpretation guidelines, and known limitations.

All statistics are computed by `src/analysis/statistics.py` (the `StatisticalEngine` class) from raw experimental data. No values are hardcoded.

---

## Tests Used

### 1. Chi-Squared Test of Independence

**Purpose:** Compare detection rates across all 5 telemetry sensors simultaneously.

**Null Hypothesis (H0):** Detection rates are independent of sensor type (all sensors detect at the same rate).

**Alternative (H1):** At least one sensor's detection rate differs significantly from the others.

**Assumptions:**
- Observations are independent
- Expected cell frequencies >= 5 (may be violated with small n)

**Interpretation:**
- p < 0.05: Reject H0; sensors differ significantly in detection capability
- p >= 0.05: Fail to reject H0; no significant difference detected
- Effect size measured by Cramer's V: small (<0.1), medium (0.1-0.3), large (>0.3)

**Implementation:** `StatisticalEngine.chi_squared_sensor_comparison()`

---

### 2. Fisher's Exact Test

**Purpose:** Pairwise comparison of two sensors' detection rates using exact probability computation.

**Null Hypothesis (H0):** The odds of detection are equal for both sensors.

**Assumptions:**
- 2x2 contingency table (detected/missed x sensor A/sensor B)
- No minimum sample size requirement (exact test)

**Interpretation:**
- Odds ratio = 1: Equal detection odds
- Odds ratio > 1: Sensor A detects more than sensor B
- p < 0.05: The difference is statistically significant

**Implementation:** `StatisticalEngine.fisher_exact_test()`

---

### 3. Wilson Score Confidence Interval

**Purpose:** Estimate the true detection rate for each sensor with a confidence interval.

**Formula:** Wilson score interval (not Wald), which performs well even for small samples and extreme proportions.

**Confidence Level:** 95% (z = 1.96)

**Interpretation:**
- The interval [lower, upper] contains the true detection rate with 95% confidence
- Wider intervals indicate less certainty (smaller sample)

**Implementation:** `StatisticalEngine.wilson_confidence_interval()`

---

### 4. Cochran's Q Test

**Purpose:** Test whether detection rates are consistent across experimental runs (cross-run reproducibility).

**Null Hypothesis (H0):** The proportion of detections is the same across all runs.

**Assumptions:**
- Binary outcome (detected / not detected) per test case per run
- Same test cases measured across all runs
- At least 2 runs

**Interpretation:**
- Q = 0, p = 1.0: Perfect consistency across runs
- p < 0.05: Significant variation between runs (non-reproducible results)

**Implementation:** `StatisticalEngine.cochrans_q_test()`

---

### 5. Friedman Test

**Purpose:** Non-parametric alternative to repeated-measures ANOVA for comparing conditions.

**Null Hypothesis (H0):** No difference in event counts (or detection metrics) across conditions.

**Assumptions:**
- At least 3 conditions (groups or runs)
- Matched observations across conditions
- Ordinal or continuous data

**Interpretation:**
- p < 0.05: Significant difference across conditions
- Uses ranks rather than raw values, robust to non-normality

**Implementation:** `StatisticalEngine.friedman_test()`

---

### 6. Jaccard Similarity

**Purpose:** Measure overlap between which test cases two sensors detect.

**Formula:** |A intersection B| / |A union B|

**Interpretation:**
- 1.0: Both sensors detect exactly the same test cases
- 0.0: No overlap in detected test cases
- Higher values indicate redundant sensors; lower values indicate complementary sensors

**Implementation:** `StatisticalEngine.jaccard_similarity()`

---

### 7. Cramer's V

**Purpose:** Effect size measure for the chi-squared test, normalized to [0, 1].

**Formula:** sqrt(chi2 / (n * (k - 1)))

**Interpretation:**
- < 0.1: Negligible association
- 0.1 - 0.3: Small to medium association
- 0.3 - 0.5: Medium to large association
- > 0.5: Large association

**Implementation:** `StatisticalEngine.cramers_v()`

---

### 8. Ablation Contribution Analysis

**Purpose:** Measure each sensor's marginal contribution to overall detection.

**Method:** Compare detection rate with all sensors active vs. detection rate with only one sensor active. The contribution is the fraction of test cases each individual sensor detects.

**Interpretation:**
- Higher contribution = sensor is more valuable for detection
- Zero contribution = sensor adds no unique detections
- Used to identify which sensors are essential vs. redundant

**Implementation:** `StatisticalEngine.compute_ablation_contributions()`

---

## Known Limitations

### Small Sample Size (n=23)

With only 23 test cases across 3 runs:

1. **Chi-squared test:** Expected cell frequencies may fall below 5, reducing test validity. Fisher's exact test is used as a complement for pairwise comparisons.

2. **Power:** With small n, we have limited statistical power to detect real differences. Non-significant p-values should be interpreted as "insufficient evidence" rather than "no difference."

3. **Effect size:** Cramer's V and odds ratios are more informative than p-values at this sample size.

4. **Confidence intervals:** Wilson intervals will be wide, reflecting genuine uncertainty.

### Simulation-Based Data

Test cases use behavioral simulation (inert string references, benign compilations) rather than actual bypass attempts. Statistical results describe detection of simulated patterns, not real bypass activity.

### Non-Independence

Some test cases within the same group share behavioral characteristics, potentially violating the independence assumption. Results should be interpreted as within-experiment findings, not generalizable population statistics.

### Single Lab Environment

All runs executed on the same VM (amsi-lab-vm). Results may not generalize to different Windows versions, patch levels, or Defender configurations.
