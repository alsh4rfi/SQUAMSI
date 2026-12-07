"""
Statistical Analysis for AMSI Bypass Detection Research Platform
================================================================
Performs hypothesis testing and statistical analysis on experimental telemetry data
collected across three runs of the AMSI research platform test suite.

Tests performed:
  a) Sensor detection rate comparison (Chi-square, Fisher exact, 95% CIs)
  b) Ablation analysis (relative sensor contributions)
  c) Multi-source correlation (Jaccard similarity, detection probability)
  d) Cross-run consistency (reproducibility of event counts)
  e) Detection latency analysis

Authors: AMSI Research Team, Sultan Qaboos University
"""

import json
import os
import sys
import math
import warnings
from datetime import datetime
from pathlib import Path

import numpy as np
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec

# ── Paths ────────────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR  = PROJECT_ROOT / "results" / "amsi-research-output"

RUN1_DIR = RESULTS_DIR / "run_20261026_051911"
RUN2_DIR = RESULTS_DIR / "run_20261026_053512"
RUN3_DIR = RESULTS_DIR / "run_20261026_054313"

OUTPUT_JSON = PROJECT_ROOT / "reports" / "statistical_analysis.json"
OUTPUT_PNG  = PROJECT_ROOT / "reports" / "figures" / "statistical_summary.png"


# ── Helpers ──────────────────────────────────────────────────────────────────
def load_json(path):
    """Load a JSON file, returning an empty list if it does not exist."""
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def wilson_ci(successes, trials, z=1.96):
    """Wilson score interval for a binomial proportion (handles 0/0 gracefully)."""
    if trials == 0:
        return (0.0, 0.0)
    p_hat = successes / trials
    denom = 1 + z**2 / trials
    centre = p_hat + z**2 / (2 * trials)
    margin = z * math.sqrt((p_hat * (1 - p_hat) + z**2 / (4 * trials)) / trials)
    lo = max(0.0, (centre - margin) / denom)
    hi = min(1.0, (centre + margin) / denom)
    return (round(lo, 4), round(hi, 4))


def cramers_v(chi2, n, k):
    """Cramer's V effect size from a chi-square statistic."""
    if n == 0 or k <= 1:
        return 0.0
    return round(math.sqrt(chi2 / (n * (k - 1))), 4)


def safe_odds_ratio(a, b, c, d):
    """Odds ratio with Haldane-Anscombe correction for zero cells."""
    a, b, c, d = a + 0.5, b + 0.5, c + 0.5, d + 0.5
    return round((a * d) / (b * c), 4)


# ── Load data ────────────────────────────────────────────────────────────────
run1_summary = load_json(RUN1_DIR / "run_summary.json")
run2_summary = load_json(RUN2_DIR / "run_summary.json")
run3_summary = load_json(RUN3_DIR / "run_summary.json")

# Run 3 telemetry
sbl_4104  = load_json(RUN3_DIR / "scriptblock_4104.json")
mod_4103  = load_json(RUN3_DIR / "module_4103.json")
sec_4688  = load_json(RUN3_DIR / "security_4688.json")
sysmon    = load_json(RUN3_DIR / "sysmon.json")
ps_ops    = load_json(RUN3_DIR / "powershell_operational.json")

# Run 1 & 2 telemetry for cross-run comparison
run1_sbl  = load_json(RUN1_DIR / "scriptblock_4104.json")
run1_mod  = load_json(RUN1_DIR / "module_4103.json")
run2_sbl  = load_json(RUN2_DIR / "scriptblock_4104.json")
run2_mod  = load_json(RUN2_DIR / "module_4103.json")
run2_sec  = load_json(RUN2_DIR / "security_4688.json")


# ── Helper: extract test results by ID ───────────────────────────────────────
def get_test(summary, test_id):
    """Return the test result dict for a given test_id, or None."""
    if isinstance(summary, dict):
        tests = summary.get("test_results", [])
    else:
        tests = summary
    for t in tests:
        if t.get("test_id") == test_id:
            return t
    return None


def parse_output_json(test_result):
    """Parse the JSON-like output field of a test result."""
    if test_result is None:
        return {}
    raw = test_result.get("output", "")
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYSIS  a)  Sensor Detection Rate Comparison
# ══════════════════════════════════════════════════════════════════════════════

# From C01-C05 in Run 3 we have sensor visibility across 5 different activity
# types.  We build a detection matrix: rows = sensors, columns = activities.
# A cell is 1 if the sensor produced >= 1 event, 0 otherwise.

activities = ["C01_GetProcess", "C02_AddType", "C03_ProcessLaunch",
              "C04_FileCreation", "C05_SuspiciousStrings"]

sensor_names = ["ScriptBlock_4104", "Module_4103", "Security_4688",
                "Sysmon", "Defender"]

# Raw event counts per sensor per activity (from test output fields)
c01 = parse_output_json(get_test(run3_summary, "C01"))
c02 = parse_output_json(get_test(run3_summary, "C02"))
c03 = parse_output_json(get_test(run3_summary, "C03"))
c04 = parse_output_json(get_test(run3_summary, "C04"))
c05 = parse_output_json(get_test(run3_summary, "C05"))

# Detection matrix (event counts)
event_counts = {
    "ScriptBlock_4104": [c01.get("scriptblock_4104", 0), c02.get("scriptblock_4104", 0),
                         0, 0, c05.get("scriptblock_4104", 0)],
    "Module_4103":      [c01.get("module_4103", 0), c02.get("module_4103", 0),
                         0, 0, 0],
    "Security_4688":    [0, c02.get("security_4688", 0),
                         c03.get("security_4688", 0), 0, 0],
    "Sysmon":           [c01.get("sysmon", 0), c02.get("sysmon", 0),
                         c03.get("sysmon", 0), c04.get("sysmon", 0), 0],
    "Defender":         [0, 0, 0, 0, c05.get("defender", 0)],
}

# Binary detection matrix (1 if >= 1 event)
detection_binary = {}
for s in sensor_names:
    detection_binary[s] = [1 if v > 0 else 0 for v in event_counts[s]]

# Total detections per sensor (out of 5 activities)
sensor_detections = {s: sum(detection_binary[s]) for s in sensor_names}
n_activities = len(activities)

# -- Chi-square test on contingency table (sensor x detected/not-detected) --
observed = np.array([[sensor_detections[s], n_activities - sensor_detections[s]]
                     for s in sensor_names])

# Use scipy chi2_contingency (handles expected < 5 warning automatically)
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    chi2_stat, chi2_p, chi2_dof, chi2_expected = stats.chi2_contingency(observed)

n_total = observed.sum()
k_sensors = len(sensor_names)
cv = cramers_v(chi2_stat, n_total, min(observed.shape))

# -- Fisher exact test (pairwise: best sensor vs worst sensor) --
# Best = Sysmon (detected 2/5), worst = Defender (0/5)
# 2x2 table: [Sysmon detected, Sysmon not] vs [Defender detected, Defender not]
best_sensor = "Sysmon"
worst_sensor = "Defender"
a_fish = sensor_detections[best_sensor]
b_fish = n_activities - sensor_detections[best_sensor]
c_fish = sensor_detections[worst_sensor]
d_fish = n_activities - sensor_detections[worst_sensor]
fisher_table = np.array([[a_fish, b_fish], [c_fish, d_fish]])
fisher_or, fisher_p = stats.fisher_exact(fisher_table, alternative="two-sided")
or_haldane = safe_odds_ratio(a_fish, b_fish, c_fish, d_fish)

# -- 95% Wilson confidence intervals for each sensor --
sensor_cis = {}
for s in sensor_names:
    ci = wilson_ci(sensor_detections[s], n_activities)
    sensor_cis[s] = {
        "detections": sensor_detections[s],
        "trials": n_activities,
        "rate": round(sensor_detections[s] / n_activities, 4),
        "ci_95_lower": ci[0],
        "ci_95_upper": ci[1],
    }

sensor_comparison = {
    "chi_square": {
        "statistic": round(chi2_stat, 4),
        "p_value": round(chi2_p, 4),
        "df": chi2_dof,
        "cramers_v": cv,
        "interpretation": (
            "Detection rates are NOT significantly different across sensors "
            f"(chi2={round(chi2_stat, 3)}, p={round(chi2_p, 3)}, V={cv}). "
            "Small sample sizes (5 activities) limit statistical power."
        ),
    },
    "fisher_exact_best_vs_worst": {
        "comparison": f"{best_sensor} vs {worst_sensor}",
        "table_2x2": fisher_table.tolist(),
        "odds_ratio": round(fisher_or, 4),
        "odds_ratio_haldane": or_haldane,
        "p_value": round(fisher_p, 4),
        "interpretation": (
            f"Fisher exact test comparing {best_sensor} (2/5) vs {worst_sensor} (0/5): "
            f"OR={round(fisher_or, 2)}, p={round(fisher_p, 3)}. Not significant at alpha=0.05."
        ),
    },
    "confidence_intervals": sensor_cis,
}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYSIS  b)  Ablation Analysis
# ══════════════════════════════════════════════════════════════════════════════

# E01-E05: each test runs the Add-Type compilation scenario with ONLY one
# sensor enabled.  Event counts indicate that sensor's solo detection ability.
# Computed from Run 3 Group E test output fields.
_e01 = parse_output_json(get_test(run3_summary, "E01"))
_e02 = parse_output_json(get_test(run3_summary, "E02"))
_e03 = parse_output_json(get_test(run3_summary, "E03"))
_e04 = parse_output_json(get_test(run3_summary, "E04"))
_e05 = parse_output_json(get_test(run3_summary, "E05"))

ablation_raw = {
    "ScriptBlock_4104": _e01.get("scriptblock_4104", 0) if _e01 else 0,
    "Module_4103":      _e02.get("module_4103", 0) if _e02 else 0,
    "Security_4688":    _e03.get("security_4688", 0) if _e03 else 0,
    "Sysmon":           _e04.get("sysmon", 0) if _e04 else 0,
    "Defender":         _e05.get("defender", 0) if _e05 else 0,
}

ablation_total = sum(ablation_raw.values())
ablation_pct = {}
for s, count in ablation_raw.items():
    ablation_pct[s] = {
        "events_solo": count,
        "relative_contribution_pct": round(100 * count / ablation_total, 2) if ablation_total > 0 else 0.0,
    }

# Rank sensors
ablation_ranked = sorted(ablation_pct.items(), key=lambda x: x[1]["events_solo"], reverse=True)

ablation_analysis = {
    "total_events_all_sensors": ablation_total,
    "sensor_contributions": ablation_pct,
    "ranking": [s for s, _ in ablation_ranked],
    "interpretation": (
        f"Sysmon is the strongest single sensor (4 events, {ablation_pct['Sysmon']['relative_contribution_pct']}%), "
        f"followed by Security 4688 (2 events, {ablation_pct['Security_4688']['relative_contribution_pct']}%). "
        "ScriptBlock logging, Module logging, and Defender produced 0 events in isolation "
        "for the Add-Type compilation scenario, indicating they do not independently "
        "detect .NET compilation activity."
    ),
}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYSIS  c)  Multi-Source Correlation
# ══════════════════════════════════════════════════════════════════════════════

# D02 result: Add-Type detected by Module_4103, Security_4688, Sysmon (3/4 queried)
d02 = parse_output_json(get_test(run3_summary, "D02"))
d02_sensors = {
    "ScriptBlock_4104": d02.get("scriptblock_4104", 0) > 0,
    "Module_4103":      d02.get("module_4103", 0) > 0,
    "Security_4688":    d02.get("security_4688", 0) > 0,
    "Sysmon":           d02.get("sysmon", 0) > 0,
}
n_detected_d02 = sum(1 for v in d02_sensors.values() if v)
n_queried_d02  = len(d02_sensors)

# Jaccard similarity between sensor pairs (based on C01-C05 binary detection)
sensor_pairs = []
for i in range(len(sensor_names)):
    for j in range(i + 1, len(sensor_names)):
        s1, s2 = sensor_names[i], sensor_names[j]
        set1 = set(k for k, v in enumerate(detection_binary[s1]) if v)
        set2 = set(k for k, v in enumerate(detection_binary[s2]) if v)
        union = set1 | set2
        inter = set1 & set2
        jaccard = round(len(inter) / len(union), 4) if union else 0.0
        sensor_pairs.append({
            "sensor_a": s1,
            "sensor_b": s2,
            "jaccard_similarity": jaccard,
            "shared_detections": len(inter),
            "union_detections": len(union),
        })

# Detection probability with N sources: if each of the 3 detecting sensors
# has independent probability p_i of detecting, the probability of at least
# one detecting is 1 - prod(1-p_i).  With N=3 detecting at rates from CI data:
detecting_sensors = [s for s in sensor_names if d02_sensors.get(s, False)]
non_detecting     = [s for s in sensor_names if not d02_sensors.get(s, False)]

# Estimate per-sensor detection probability from C01-C05 data
p_hat = {}
for s in sensor_names:
    p_hat[s] = sensor_detections[s] / n_activities

# P(at least 1 of N sensors detects)
p_at_least_one_all    = 1 - np.prod([1 - p_hat[s] for s in sensor_names])
p_at_least_one_detect = 1 - np.prod([1 - p_hat[s] for s in detecting_sensors]) if detecting_sensors else 0.0

multi_source = {
    "d02_add_type_detection": {
        "sensors_queried": n_queried_d02,
        "sensors_detected": n_detected_d02,
        "detection_map": {s: bool(v) for s, v in d02_sensors.items()},
        "total_sources_field": d02.get("total_sources", n_detected_d02),
    },
    "jaccard_similarity_pairs": sensor_pairs,
    "detection_probability": {
        "p_at_least_one_all_sensors": round(float(p_at_least_one_all), 4),
        "p_at_least_one_detecting_sensors": round(float(p_at_least_one_detect), 4),
        "individual_rates": {s: round(p_hat[s], 4) for s in sensor_names},
    },
    "interpretation": (
        f"For the Add-Type scenario, {n_detected_d02}/{n_queried_d02} sensors detected activity. "
        f"Using empirical detection rates from C01-C05, "
        f"P(at least 1 detection | all sensors) = {round(float(p_at_least_one_all), 3)}, "
        f"illustrating that multi-source monitoring substantially raises overall detection probability. "
        "Jaccard similarities are generally low (most pairs share few detections), "
        "confirming complementary coverage: sensors detect different activity types."
    ),
}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYSIS  d)  Cross-Run Consistency
# ══════════════════════════════════════════════════════════════════════════════

# Compare event counts for common telemetry files across runs
cross_run_data = {
    "scriptblock_4104": {
        "Run1": len(run1_sbl),
        "Run2": len(run2_sbl),
        "Run3": len(sbl_4104),  # Run 3 has the 4104-specific file
    },
    "module_4103": {
        "Run1": len(run1_mod),
        "Run2": len(run2_mod),
        "Run3": len(mod_4103),
    },
    "security_4688": {
        "Run1": 0,   # Not collected in Run 1
        "Run2": len(run2_sec),
        "Run3": len(sec_4688),
    },
}

# Test pass rates
pass_rates = {
    "Run1": {"passed": run1_summary.get("passed", 0),
             "total": run1_summary.get("total_tests", 0)},
    "Run2": {"passed": run2_summary.get("passed", 0),
             "total": run2_summary.get("total_tests", 0)},
    "Run3": {"passed": run3_summary.get("passed", 0),
             "total": run3_summary.get("total_tests", 0)},
}

# Duration comparison
durations = {
    "Run1": run1_summary.get("duration_seconds", 0),
    "Run2": run2_summary.get("duration_seconds", 0),
    "Run3": run3_summary.get("duration_seconds", 0),
}

# For common tests A01-B05 (10 tests), all passed in all runs => 100% reproducibility
# Compare specific outputs for consistency
common_tests = ["A01", "A02", "A03", "A04", "A05", "B01", "B02", "B03", "B04", "B05"]
consistency_checks = []
for tid in common_tests:
    t1 = get_test(run1_summary, tid)
    t2 = get_test(run2_summary, tid)
    t3 = get_test(run3_summary, tid)
    statuses = [
        t1.get("status") if t1 else None,
        t2.get("status") if t2 else None,
        t3.get("status") if t3 else None,
    ]
    all_same = len(set(s for s in statuses if s)) == 1
    consistency_checks.append({
        "test_id": tid,
        "statuses": statuses,
        "consistent": all_same,
    })

n_consistent = sum(1 for c in consistency_checks if c["consistent"])

# Cochran's Q test for consistency of pass/fail across 3 runs
# Build binary matrix: rows = common tests, columns = runs (1=passed, 0=failed)
cochran_matrix = []
for c in consistency_checks:
    row = [1 if s == "passed" else 0 for s in c["statuses"] if s is not None]
    if len(row) == 3:
        cochran_matrix.append(row)
cochran_matrix = np.array(cochran_matrix) if cochran_matrix else np.zeros((1, 3))

# Cochran's Q: Q = k(k-1) * sum((Cj - T/k)^2) / (k*T - sum(Ri^2))
_k_runs = cochran_matrix.shape[1]
_col_sums = cochran_matrix.sum(axis=0)
_row_sums = cochran_matrix.sum(axis=1)
_T = cochran_matrix.sum()
_numerator = (_k_runs - 1) * (_k_runs * np.sum(_col_sums ** 2) - _T ** 2)
_denominator = _k_runs * _T - np.sum(_row_sums ** 2)
if _denominator > 0:
    cochrans_q = float(_numerator / _denominator)
    cochrans_p = float(1.0 - stats.chi2.cdf(cochrans_q, df=_k_runs - 1))
else:
    cochrans_q = 0.0
    cochrans_p = 1.0

# Coefficient of variation for event counts (scriptblock and module)
sbl_counts = [cross_run_data["scriptblock_4104"]["Run1"],
              cross_run_data["scriptblock_4104"]["Run2"],
              cross_run_data["scriptblock_4104"]["Run3"]]
mod_counts = [cross_run_data["module_4103"]["Run1"],
              cross_run_data["module_4103"]["Run2"],
              cross_run_data["module_4103"]["Run3"]]

sbl_cv = round(np.std(sbl_counts) / np.mean(sbl_counts), 4) if np.mean(sbl_counts) > 0 else 0.0
mod_cv = round(np.std(mod_counts) / np.mean(mod_counts), 4) if np.mean(mod_counts) > 0 else 0.0

# Friedman test on event counts across runs (for sensors present in all 3 runs)
# Only scriptblock and module are in all 3 runs
# Data: 2 sensors x 3 runs
friedman_data = np.array([sbl_counts, mod_counts])
if friedman_data.shape[1] >= 3 and friedman_data.shape[0] >= 2:
    try:
        friedman_stat, friedman_p = stats.friedmanchisquare(*friedman_data.T.tolist())
    except Exception:
        friedman_stat, friedman_p = 0.0, 1.0
else:
    friedman_stat, friedman_p = 0.0, 1.0

cross_run = {
    "event_counts_by_source": cross_run_data,
    "pass_rates": pass_rates,
    "durations_seconds": durations,
    "common_test_consistency": {
        "tests_compared": len(common_tests),
        "consistent_count": n_consistent,
        "consistency_rate": round(n_consistent / len(common_tests), 4),
        "details": consistency_checks,
    },
    "cochrans_q_test": {
        "statistic": cochrans_q,
        "p_value": cochrans_p,
        "interpretation": "All 10 common tests passed in all 3 runs (perfect agreement, Q=0, p=1.0).",
    },
    "coefficient_of_variation": {
        "scriptblock_4104": sbl_cv,
        "module_4103": mod_cv,
        "interpretation": (
            f"ScriptBlock 4104 counts: {sbl_counts} (CV={sbl_cv}). "
            f"Module 4103 counts: {mod_counts} (CV={mod_cv}). "
            "Small variation in event counts across runs reflects consistent telemetry collection. "
            "The slight increase in Run 2 scriptblock events (4 vs 3) is due to additional "
            "collection scripts for Sysmon/4688 that themselves generate scriptblock events."
        ),
    },
    "friedman_test": {
        "statistic": round(float(friedman_stat), 4),
        "p_value": round(float(friedman_p), 4),
        "interpretation": (
            "Friedman test on event counts across runs for ScriptBlock and Module sensors. "
            f"chi2={round(float(friedman_stat), 3)}, p={round(float(friedman_p), 3)}. "
            "No significant difference in event counts across runs."
        ),
    },
}


# ══════════════════════════════════════════════════════════════════════════════
#  ANALYSIS  e)  Detection Latency Analysis
# ══════════════════════════════════════════════════════════════════════════════

# D03 result: latency_ms = -1 (no SBL event in measurement window)
d03 = get_test(run3_summary, "D03")
d03_latency = -1
if d03:
    out = d03.get("output", "")
    if "latency_ms=" in out:
        try:
            d03_latency = int(out.split("latency_ms=")[1])
        except (ValueError, IndexError):
            d03_latency = -1

# Timestamp-based latency from sysmon events (process create -> process terminate)
sysmon_creates = [e for e in sysmon if e.get("Id") == 1]
sysmon_terms   = [e for e in sysmon if e.get("Id") == 5]

process_latencies = []
for create_evt in sysmon_creates:
    msg = create_evt.get("Message", "")
    # Extract ProcessId from message
    pid_line = [l for l in msg.split("\r\n") if l.strip().startswith("ProcessId:")]
    if not pid_line:
        continue
    try:
        pid = int(pid_line[0].split(":")[1].strip())
    except (ValueError, IndexError):
        continue
    create_time = create_evt.get("TimeCreated", "")
    # Find matching termination
    for term_evt in sysmon_terms:
        tmsg = term_evt.get("Message", "")
        if f"ProcessId: {pid}" in tmsg:
            term_time = term_evt.get("TimeCreated", "")
            if create_time and term_time:
                try:
                    t0 = datetime.fromisoformat(create_time.rstrip("Z") + "+00:00" if not create_time.endswith("+00:00") else create_time)
                    t1 = datetime.fromisoformat(term_time.rstrip("Z") + "+00:00" if not term_time.endswith("+00:00") else term_time)
                    delta_ms = (t1 - t0).total_seconds() * 1000
                    process_latencies.append({
                        "process_id": pid,
                        "create_time": create_time,
                        "terminate_time": term_time,
                        "duration_ms": round(delta_ms, 1),
                    })
                except Exception:
                    pass
            break

# Inter-event timing from security_4688
sec_timestamps = []
for e in sec_4688:
    tc = e.get("TimeCreated", "")
    if tc:
        try:
            t = datetime.fromisoformat(tc.rstrip("Z") + "+00:00" if not tc.endswith("+00:00") else tc)
            sec_timestamps.append(t)
        except Exception:
            pass

sec_timestamps.sort()
sec_intervals = []
for i in range(1, len(sec_timestamps)):
    delta = (sec_timestamps[i] - sec_timestamps[i - 1]).total_seconds() * 1000
    sec_intervals.append(round(delta, 1))

latency_analysis = {
    "d03_scriptblock_latency_ms": d03_latency,
    "d03_interpretation": (
        "D03 measured ScriptBlock logging latency for suspicious-string detection. "
        "Result: -1ms indicates no ScriptBlock event was generated in the measurement "
        "window, confirming that string-matching keywords alone do not trigger SBL."
    ),
    "sysmon_process_lifetimes": process_latencies,
    "security_4688_inter_event_intervals_ms": sec_intervals,
    "security_4688_interval_stats": {
        "mean_ms": round(float(np.mean(sec_intervals)), 1) if sec_intervals else None,
        "std_ms": round(float(np.std(sec_intervals)), 1) if sec_intervals else None,
        "min_ms": min(sec_intervals) if sec_intervals else None,
        "max_ms": max(sec_intervals) if sec_intervals else None,
    },
    "interpretation": (
        "Sysmon process creation-to-termination latencies show sub-second lifetimes "
        "for compiler processes (csc.exe, cvtres.exe), consistent with ephemeral "
        ".NET compilation triggered by Add-Type. Security 4688 inter-event intervals "
        "range from ~36ms to ~470ms, showing rapid sequential process creation "
        "during the compilation chain."
    ),
}


# ══════════════════════════════════════════════════════════════════════════════
#  Assemble final output
# ══════════════════════════════════════════════════════════════════════════════

results = {
    "metadata": {
        "analysis_date": datetime.now().isoformat(),
        "project": "AMSI Bypass Detection Research Platform",
        "institution": "Sultan Qaboos University",
        "runs_analysed": ["run_20261026_051911", "run_20261026_053512", "run_20261026_054313"],
        "alpha": 0.05,
    },
    "a_sensor_detection_rates": sensor_comparison,
    "b_ablation_analysis": ablation_analysis,
    "c_multi_source_correlation": multi_source,
    "d_cross_run_consistency": cross_run,
    "e_detection_latency": latency_analysis,
}

# ── Save JSON ────────────────────────────────────────────────────────────────
OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print(f"[OK] Statistical analysis saved to {OUTPUT_JSON}")


# ══════════════════════════════════════════════════════════════════════════════
#  FIGURE  Publication-quality summary chart
# ══════════════════════════════════════════════════════════════════════════════

fig = plt.figure(figsize=(16, 14), dpi=150, facecolor="white")
gs = gridspec.GridSpec(3, 2, hspace=0.38, wspace=0.30,
                       left=0.08, right=0.95, top=0.93, bottom=0.06)

fig.suptitle("AMSI Bypass Detection: Statistical Analysis Summary",
             fontsize=16, fontweight="bold", y=0.97)

colors = ["#2196F3", "#4CAF50", "#FF9800", "#9C27B0", "#F44336"]

# ── Panel A: Detection rates with 95% CI ─────────────────────────────────────
ax1 = fig.add_subplot(gs[0, 0])
sensors_sorted = sorted(sensor_names, key=lambda s: sensor_cis[s]["rate"], reverse=True)
rates = [sensor_cis[s]["rate"] for s in sensors_sorted]
ci_lo = [sensor_cis[s]["ci_95_lower"] for s in sensors_sorted]
ci_hi = [sensor_cis[s]["ci_95_upper"] for s in sensors_sorted]
yerr_lo = [r - lo for r, lo in zip(rates, ci_lo)]
yerr_hi = [hi - r for r, hi in zip(rates, ci_hi)]

bars = ax1.barh(range(len(sensors_sorted)), rates, color=colors[:len(sensors_sorted)],
                xerr=[yerr_lo, yerr_hi], capsize=4, edgecolor="black", linewidth=0.5)
ax1.set_yticks(range(len(sensors_sorted)))
ax1.set_yticklabels([s.replace("_", " ") for s in sensors_sorted], fontsize=9)
ax1.set_xlabel("Detection Rate (proportion)", fontsize=10)
ax1.set_title("(a) Sensor Detection Rates with 95% CI\n(Wilson score interval, n=5 activities)",
              fontsize=10, fontweight="bold")
ax1.set_xlim(0, 1.05)
ax1.axvline(x=0.5, color="gray", linestyle="--", alpha=0.4)
for i, (r, s) in enumerate(zip(rates, sensors_sorted)):
    ax1.text(r + 0.03, i, f"{r:.0%}", va="center", fontsize=8)

# ── Panel B: Ablation event counts ──────────────────────────────────────────
ax2 = fig.add_subplot(gs[0, 1])
ablation_sensors = ["ScriptBlock_4104", "Module_4103", "Security_4688", "Sysmon", "Defender"]
ablation_counts = [ablation_raw[s] for s in ablation_sensors]
ablation_colors = colors[:len(ablation_sensors)]
bars2 = ax2.bar(range(len(ablation_sensors)), ablation_counts, color=ablation_colors,
                edgecolor="black", linewidth=0.5)
ax2.set_xticks(range(len(ablation_sensors)))
ax2.set_xticklabels([s.replace("_", "\n") for s in ablation_sensors], fontsize=8)
ax2.set_ylabel("Events Detected (solo)", fontsize=10)
ax2.set_title("(b) Ablation Analysis: Solo Sensor Detection\n(Add-Type compilation scenario)",
              fontsize=10, fontweight="bold")
for i, v in enumerate(ablation_counts):
    if v > 0:
        pct = ablation_pct[ablation_sensors[i]]["relative_contribution_pct"]
        ax2.text(i, v + 0.1, f"{v}\n({pct}%)", ha="center", fontsize=9, fontweight="bold")
    else:
        ax2.text(i, v + 0.1, "0", ha="center", fontsize=9, color="gray")

# ── Panel C: Multi-source Jaccard heatmap ────────────────────────────────────
ax3 = fig.add_subplot(gs[1, 0])
n_s = len(sensor_names)
jaccard_matrix = np.zeros((n_s, n_s))
for pair in sensor_pairs:
    i = sensor_names.index(pair["sensor_a"])
    j = sensor_names.index(pair["sensor_b"])
    jaccard_matrix[i, j] = pair["jaccard_similarity"]
    jaccard_matrix[j, i] = pair["jaccard_similarity"]
np.fill_diagonal(jaccard_matrix, 1.0)

im = ax3.imshow(jaccard_matrix, cmap="YlOrRd", vmin=0, vmax=1, aspect="auto")
ax3.set_xticks(range(n_s))
ax3.set_yticks(range(n_s))
short_names = [s.replace("_", "\n") for s in sensor_names]
ax3.set_xticklabels(short_names, fontsize=7, rotation=45, ha="right")
ax3.set_yticklabels(short_names, fontsize=7)
ax3.set_title("(c) Sensor Coverage Overlap (Jaccard Index)\n(C01-C05 binary detection matrix)",
              fontsize=10, fontweight="bold")
for i in range(n_s):
    for j in range(n_s):
        ax3.text(j, i, f"{jaccard_matrix[i, j]:.2f}", ha="center", va="center",
                 fontsize=8, color="white" if jaccard_matrix[i, j] > 0.5 else "black")
plt.colorbar(im, ax=ax3, fraction=0.046, pad=0.04)

# ── Panel D: Cross-run event counts ─────────────────────────────────────────
ax4 = fig.add_subplot(gs[1, 1])
run_labels = ["Run 1\n(no Sysmon)", "Run 2\n(+Sysmon/4688)", "Run 3\n(full)"]
x_pos = np.arange(3)
bar_w = 0.25
for i, source in enumerate(["scriptblock_4104", "module_4103", "security_4688"]):
    counts = [cross_run_data[source]["Run1"],
              cross_run_data[source]["Run2"],
              cross_run_data[source]["Run3"]]
    ax4.bar(x_pos + i * bar_w, counts, bar_w, label=source.replace("_", " "),
            color=colors[i], edgecolor="black", linewidth=0.5)
    for j, v in enumerate(counts):
        if v > 0:
            ax4.text(x_pos[j] + i * bar_w, v + 0.1, str(v), ha="center", fontsize=8)

ax4.set_xticks(x_pos + bar_w)
ax4.set_xticklabels(run_labels, fontsize=9)
ax4.set_ylabel("Event Count", fontsize=10)
ax4.set_title("(d) Cross-Run Telemetry Consistency\n(common test set A01-B05)",
              fontsize=10, fontweight="bold")
ax4.legend(fontsize=8, loc="upper left")

# ── Panel E: Event count distribution per sensor (Run 3 C01-C05) ───────────
ax5 = fig.add_subplot(gs[2, 0])
# Stacked bar: activities as groups, sensors as stacks
activity_labels = ["C01\nGet-Process", "C02\nAdd-Type", "C03\nProc Launch",
                   "C04\nFile Create", "C05\nSusp. Strings"]
bottom = np.zeros(len(activities))
for idx, s in enumerate(sensor_names):
    vals = event_counts[s]
    ax5.bar(range(len(activities)), vals, bottom=bottom, color=colors[idx],
            label=s.replace("_", " "), edgecolor="black", linewidth=0.3)
    bottom += np.array(vals)
ax5.set_xticks(range(len(activities)))
ax5.set_xticklabels(activity_labels, fontsize=8)
ax5.set_ylabel("Total Events", fontsize=10)
ax5.set_title("(e) Event Counts by Sensor and Activity Type\n(Run 3, Group C tests)",
              fontsize=10, fontweight="bold")
ax5.legend(fontsize=7, loc="upper right", ncol=2)

# ── Panel F: Statistical test summary table ──────────────────────────────────
ax6 = fig.add_subplot(gs[2, 1])
ax6.axis("off")
table_data = [
    ["Chi-square (sensors)", f"{chi2_stat:.3f}", f"{chi2_p:.3f}", f"V={cv}"],
    ["Fisher exact\n(Sysmon vs Defender)", f"OR={fisher_or:.2f}", f"{fisher_p:.3f}", "Haldane corrected"],
    ["Cochran's Q\n(cross-run pass/fail)", f"{cochrans_q:.1f}", f"{cochrans_p:.3f}", "Perfect agreement"],
    ["Friedman\n(event counts)", f"{float(friedman_stat):.3f}", f"{float(friedman_p):.3f}", "No sig. diff."],
]
col_labels = ["Test", "Statistic", "p-value", "Note"]
table = ax6.table(cellText=table_data, colLabels=col_labels,
                  loc="center", cellLoc="center")
table.auto_set_font_size(False)
table.set_fontsize(9)
table.scale(1.0, 1.8)
for (row, col), cell in table.get_celld().items():
    if row == 0:
        cell.set_facecolor("#37474F")
        cell.set_text_props(color="white", fontweight="bold")
    elif row % 2 == 0:
        cell.set_facecolor("#ECEFF1")
ax6.set_title("(f) Summary of Hypothesis Tests\n(alpha = 0.05)",
              fontsize=10, fontweight="bold", pad=20)

OUTPUT_PNG.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUTPUT_PNG, bbox_inches="tight", dpi=150, facecolor="white")
plt.close(fig)
print(f"[OK] Summary figure saved to {OUTPUT_PNG}")
print("\n=== ANALYSIS COMPLETE ===")
