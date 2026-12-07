# Statistical Validation

## 1. What was wrong before

| Earlier result | Problem | Now |
|---|---|---|
| Sensor "detection rates" of 20–40 % (n = 5) | "Detection" meant "the channel contains an event" | Outcomes come from rule matches; observation is reported separately |
| "Multi-source detection probability = 0.77" | `1 − Π(1 − pᵢ)` assumes independent sensors; the same report found two of them perfectly overlapping | Removed. Combined coverage is counted directly |
| "Sysmon contributes 66.67 %" | 4 vs 2 events from launching `cmd.exe`; counts typed into the script | Ablation computed by withholding a sensor from the rule engine |
| Cochran's Q = 0, p = 1.0, "perfect reproducibility" | Computed on pass/fail, which is always "pass" | Computed on the detection outcome; a degenerate matrix reports no result |
| Chi-squared p = 0.546, "no significant difference" | Expected counts below 5; no power | Assumptions checked; reports "insufficient data" |
| Friedman on 2 sensors × 3 runs | Two blocks | Needs ≥ 5 blocks |
| Accuracy as a headline | Misleading under imbalance and with exclusions | Reported last, with the majority-class baseline |

## 2. Rules the platform follows

1. **Unit of analysis: the execution.** Events are never counted as detections; several rule matches in one execution are one detected execution.
2. **Ground truth** is the harness's `safety` label, fixed before the rules were written.
3. **Event-level and execution-level figures are separate.** Event counts describe telemetry volume only.
4. **Missing observations are excluded and listed**, never scored. Every metric shows how many executions were excluded and why.
5. **Sample sizes accompany every rate.**
6. **Intervals:** exact Clopper–Pearson 95 % (conservative; appropriate at small n); Wilson stored alongside.
7. **Assumptions are checked in code.** A test that fails a check returns `insufficient_data`, not a significance verdict.
8. **No significance claim from insufficient data.** For exact tests the smallest attainable p-value is computed; if it is not below α the test is reported as uninformative.
9. **Precision, recall and specificity lead.** Accuracy is last.
10. **Runs are repeated measures.** Pooling them as independent samples is not done.

## 3. Metrics

Precision TP/(TP+FP) · recall = detection coverage TP/(TP+FN) · specificity TN/(TN+FP) · false-positive rate FP/(FP+TN) · F1 · accuracy · time to detect (first supporting event minus execution start, true positives only). A ratio with a zero denominator is reported as "no data (n = 0)", never as 0.

## 4. Tests

| Test | Use | Checks before a verdict |
|---|---|---|
| Chi-squared | Do sensors differ in detected / not detected | ≥ 2 non-empty rows and columns; all expected counts ≥ 5 |
| Fisher's exact | 2 × 2 comparisons | Both groups non-empty; smallest attainable p < 0.05 |
| McNemar exact | Profile vs baseline on the same executions | ≥ 1 discordant pair; ≥ 6 needed to reach 0.05 |
| Cochran's Q | Detection outcome across runs | Complete binary blocks; ≥ 4 informative blocks; non-degenerate |
| Friedman | Event counts across runs | ≥ 3 conditions; ≥ 5 blocks; variation within blocks |

## 5. Independent verification (`tests/platform/test_engines.py`)

| Check | Reference |
|---|---|
| Clopper–Pearson for 1/4 = [0.0063, 0.8059]; 0/5 upper = 0.5218 | Published exact binomial values |
| Clopper–Pearson for four (k, n) pairs | `scipy.stats.binomtest(...).proportion_ci(method="exact")` |
| Wilson 1/4 = [0.046, 0.699] | Hand calculation |
| Confusion metrics for TP 1, FP 1, TN 4, FN 3 | Hand calculation |
| Cochran's Q = 4.0, df 2 on a 6 × 3 worked example | Formula evaluated by hand in the test |
| Fisher p-value | `scipy.stats.fisher_exact` |
| Chi-squared statistic | `scipy.stats.chi2_contingency` |
| Friedman statistic | `scipy.stats.friedmanchisquare` |
| McNemar p for 9 vs 0 = 2 × 0.5⁹ | Hand calculation |
| No NaN or Infinity in any result | Strict JSON encoding |

Scoring is verified against the real runs by asserting known outcomes (`test_research_pipeline.py`), and every evidence package is re-scored from its own contents and compared with its stored outcomes.

## 6. Results (Run 3, analysis code 2.0.0)

Sample: 23 executions; **9 evaluable** at the combined scope (4 positive, 5 negative); 14 excluded (12 unverified, 1 not applicable, 1 synthetic only).

| Scope | TP | FP | TN | FN | Recall (95 % CI) | Precision (95 % CI) | Specificity |
|---|---|---|---|---|---|---|---|
| Combined | 1 | 1 | 4 | 3 | 25 % (1–81 %) | 50 % (1–99 %) | 80 % |
| Tier 1 | 1 | 1 | 4 | 3 | 25 % (1–81 %) | 50 % (1–99 %) | 80 % |
| Tier 2 | 1 | 1 | 4 | 3 | 25 % (1–81 %) | 50 % (1–99 %) | 80 % |
| Tier 3 | 1 | 0 | 5 | 3 | 25 % (1–81 %) | 100 % (3–100 %) | 100 % |
| Tier 4 | 1 | 0 | 5 | 3 | 25 % (1–81 %) | 100 % (3–100 %) | 100 % |

What the numbers support:

- One of four evaluable simulated scenarios (B02) is detected, at every tier. The three misses (B01, B04, B05) produced no observable for any sensor; they are a property of the experiment design, not of the rules.
- The keyword rule and the compiler rule each fire on the benign control A04. The correlated and behavioural rules do not.
- The intervals are too wide to rank the tiers. Fisher's exact test on Tier 1 vs Tier 3 false positives (1/5 vs 0/5) cannot reach significance at these sizes and reports `insufficient_data`.
- Rules were written with this dataset in view. All rates are in-sample.

**Ablation (Run 3, 9 detections on non-synthetic evidence).** Withholding Module Logging 4103 loses 5 detections and four rules entirely. Withholding Sysmon loses 4 detections and both correlation rules; the affected outcomes become *missing*, none becomes *not detected*. Withholding Security 4688 loses 2 detections. Script Block Logging 4104 contributed no evidence.

**Cross-run.** Combined outcome identical in all three runs for all 10 common experiments; Cochran's Q is degenerate and no verdict is reported. Tier 3 and 4 cannot be compared across runs: Runs 1 and 2 lack the process telemetry. Friedman on event counts has two usable blocks: insufficient.

## 7. What a larger study needs

To estimate a rate near 25 % to within ± 15 points takes about 32 independent evaluable positives; to detect a 30-point difference between two rules at 80 % power about 40 per arm. That requires the v2 harness, more scenarios that actually emit observables, and independent sessions or hosts.
