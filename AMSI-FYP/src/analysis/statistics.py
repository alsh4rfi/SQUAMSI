"""Statistical analysis engine: computes all statistics from raw experimental data.

Replaces hardcoded values with proper computed statistics using scipy and stdlib math.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Optional

try:
    from scipy import stats as scipy_stats
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


@dataclass
class StatisticalResult:
    test_name: str
    statistic: Optional[float] = None
    p_value: Optional[float] = None
    degrees_of_freedom: Optional[int] = None
    effect_size: Optional[float] = None
    interpretation: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class StatisticalReport:
    sensor_comparison: Optional[StatisticalResult] = None
    fisher_pairwise: list[StatisticalResult] = field(default_factory=list)
    wilson_intervals: dict[str, tuple[float, float]] = field(default_factory=dict)
    cochrans_q: Optional[StatisticalResult] = None
    friedman: Optional[StatisticalResult] = None
    jaccard_similarities: dict[str, float] = field(default_factory=dict)
    ablation_contributions: dict[str, float] = field(default_factory=dict)
    detection_probability: Optional[float] = None
    sample_size: int = 0
    sensors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "sample_size": self.sample_size,
            "sensors": self.sensors,
        }
        if self.sensor_comparison:
            d["sensor_comparison"] = {
                "test": self.sensor_comparison.test_name,
                "chi_squared": self.sensor_comparison.statistic,
                "p_value": self.sensor_comparison.p_value,
                "df": self.sensor_comparison.degrees_of_freedom,
                "cramers_v": self.sensor_comparison.effect_size,
                "interpretation": self.sensor_comparison.interpretation,
            }
        if self.fisher_pairwise:
            d["fisher_pairwise"] = [
                {
                    "pair": r.test_name,
                    "odds_ratio": r.statistic,
                    "p_value": r.p_value,
                    "interpretation": r.interpretation,
                }
                for r in self.fisher_pairwise
            ]
        if self.wilson_intervals:
            d["wilson_confidence_intervals"] = {
                s: {"lower": ci[0], "upper": ci[1]}
                for s, ci in self.wilson_intervals.items()
            }
        if self.cochrans_q:
            d["cochrans_q"] = {
                "Q": self.cochrans_q.statistic,
                "p_value": self.cochrans_q.p_value,
                "df": self.cochrans_q.degrees_of_freedom,
                "interpretation": self.cochrans_q.interpretation,
            }
        if self.friedman:
            d["friedman"] = {
                "chi_squared": self.friedman.statistic,
                "p_value": self.friedman.p_value,
                "interpretation": self.friedman.interpretation,
            }
        if self.jaccard_similarities:
            d["jaccard_similarities"] = self.jaccard_similarities
        if self.ablation_contributions:
            d["ablation_contributions"] = self.ablation_contributions
        if self.detection_probability is not None:
            d["detection_probability"] = self.detection_probability
        return d


class StatisticalEngine:

    @staticmethod
    def wilson_confidence_interval(
        successes: int, total: int, confidence: float = 0.95
    ) -> tuple[float, float]:
        if total == 0:
            return (0.0, 0.0)
        z = scipy_stats.norm.ppf(1 - (1 - confidence) / 2) if HAS_SCIPY else 1.96
        p_hat = successes / total
        denom = 1 + z**2 / total
        centre = (p_hat + z**2 / (2 * total)) / denom
        margin = (z / denom) * math.sqrt(p_hat * (1 - p_hat) / total + z**2 / (4 * total**2))
        return (max(0.0, centre - margin), min(1.0, centre + margin))

    @staticmethod
    def cramers_v(chi2: float, n: int, k: int) -> float:
        if n == 0 or k <= 1:
            return 0.0
        return math.sqrt(chi2 / (n * (k - 1)))

    @staticmethod
    def jaccard_similarity(set_a: set, set_b: set) -> float:
        if not set_a and not set_b:
            return 1.0
        union = set_a | set_b
        if not union:
            return 0.0
        return len(set_a & set_b) / len(union)

    @staticmethod
    def chi_squared_sensor_comparison(
        detection_matrix: dict[str, dict[str, bool]]
    ) -> StatisticalResult:
        """Chi-squared test on detection rates across sensors.

        Args:
            detection_matrix: {test_case_id: {sensor_name: detected_bool}}
        """
        if not HAS_SCIPY:
            return StatisticalResult(
                test_name="chi_squared",
                interpretation="scipy not available; cannot compute",
            )

        sensors = sorted({s for row in detection_matrix.values() for s in row})
        if len(sensors) < 2:
            return StatisticalResult(
                test_name="chi_squared",
                interpretation="Need at least 2 sensors for comparison",
            )

        observed = []
        for sensor in sensors:
            detected = sum(1 for row in detection_matrix.values() if row.get(sensor, False))
            missed = len(detection_matrix) - detected
            observed.append([detected, missed])

        try:
            chi2, p, dof, _ = scipy_stats.chi2_contingency(observed)
        except ValueError:
            return StatisticalResult(
                test_name="chi_squared",
                interpretation="Contingency table computation failed (likely all-zero column)",
            )

        n = sum(sum(row) for row in observed)
        k = len(sensors)
        v = StatisticalEngine.cramers_v(chi2, n, k)

        if p < 0.05:
            interp = f"Significant difference in detection rates across sensors (p={p:.4f})"
        else:
            interp = f"No significant difference in detection rates across sensors (p={p:.4f})"

        return StatisticalResult(
            test_name="chi_squared",
            statistic=chi2,
            p_value=p,
            degrees_of_freedom=dof,
            effect_size=v,
            interpretation=interp,
            details={"sensors": sensors, "observed": observed},
        )

    @staticmethod
    def fisher_exact_test(
        sensor_a_counts: tuple[int, int],
        sensor_b_counts: tuple[int, int],
    ) -> StatisticalResult:
        """Fisher exact test for 2x2 comparison of two sensors.

        Args:
            sensor_a_counts: (detected, missed) for sensor A
            sensor_b_counts: (detected, missed) for sensor B
        """
        if not HAS_SCIPY:
            return StatisticalResult(
                test_name="fisher_exact",
                interpretation="scipy not available",
            )

        table = [list(sensor_a_counts), list(sensor_b_counts)]
        try:
            odds_ratio, p = scipy_stats.fisher_exact(table)
        except ValueError:
            return StatisticalResult(
                test_name="fisher_exact",
                interpretation="Fisher exact test failed on input table",
            )

        if math.isinf(odds_ratio):
            odds_ratio_safe = float("inf")
            interp = f"Infinite odds ratio (one sensor detected all, other missed all); p={p:.4f}"
        else:
            odds_ratio_safe = odds_ratio
            interp = f"Odds ratio={odds_ratio:.3f}, p={p:.4f}"

        return StatisticalResult(
            test_name="fisher_exact",
            statistic=odds_ratio_safe,
            p_value=p,
            interpretation=interp,
        )

    @staticmethod
    def cochrans_q_test(binary_matrix: list[list[int]]) -> StatisticalResult:
        """Cochran's Q test for consistency across runs.

        Args:
            binary_matrix: list of rows, each row is [run1_detected, run2_detected, ...]
                           where each value is 0 or 1. Rows = test cases, columns = runs.
        """
        if not binary_matrix or not binary_matrix[0]:
            return StatisticalResult(
                test_name="cochrans_q",
                interpretation="Empty matrix",
            )

        n = len(binary_matrix)
        k = len(binary_matrix[0])

        if k < 2:
            return StatisticalResult(
                test_name="cochrans_q",
                interpretation="Need at least 2 runs for Cochran's Q",
            )

        col_totals = [sum(row[j] for row in binary_matrix) for j in range(k)]
        row_totals = [sum(row) for row in binary_matrix]

        T = sum(col_totals)
        sum_cj_sq = sum(c**2 for c in col_totals)
        sum_ri_sq = sum(r**2 for r in row_totals)
        sum_ri = sum(row_totals)

        numerator = (k - 1) * (k * sum_cj_sq - T**2)
        denominator = k * sum_ri - sum_ri_sq

        if denominator == 0:
            return StatisticalResult(
                test_name="cochrans_q",
                statistic=0.0,
                p_value=1.0,
                degrees_of_freedom=k - 1,
                interpretation="All runs produced identical results (Q=0, p=1.0)",
            )

        Q = numerator / denominator
        df = k - 1

        if HAS_SCIPY:
            p = 1 - scipy_stats.chi2.cdf(Q, df)
        else:
            p = None

        if p is not None and p >= 0.05:
            interp = f"No significant difference across runs (Q={Q:.3f}, p={p:.4f})"
        elif p is not None:
            interp = f"Significant difference across runs (Q={Q:.3f}, p={p:.4f})"
        else:
            interp = f"Q={Q:.3f}, df={df} (p-value requires scipy)"

        return StatisticalResult(
            test_name="cochrans_q",
            statistic=Q,
            p_value=p,
            degrees_of_freedom=df,
            interpretation=interp,
        )

    @staticmethod
    def friedman_test(data_matrix: list[list[float]]) -> StatisticalResult:
        """Friedman test for differences across repeated measures.

        Args:
            data_matrix: each sub-list is one condition's observations across subjects.
                         Need at least 3 conditions (sub-lists) with matching lengths.
        """
        if not HAS_SCIPY:
            return StatisticalResult(
                test_name="friedman",
                interpretation="scipy not available",
            )

        if len(data_matrix) < 3:
            return StatisticalResult(
                test_name="friedman",
                interpretation="Friedman test requires at least 3 conditions",
            )

        try:
            chi2, p = scipy_stats.friedmanchisquare(*data_matrix)
        except ValueError as e:
            return StatisticalResult(
                test_name="friedman",
                interpretation=f"Friedman test failed: {e}",
            )

        if p >= 0.05:
            interp = f"No significant difference across conditions (chi2={chi2:.3f}, p={p:.4f})"
        else:
            interp = f"Significant difference across conditions (chi2={chi2:.3f}, p={p:.4f})"

        return StatisticalResult(
            test_name="friedman",
            statistic=chi2,
            p_value=p,
            interpretation=interp,
        )

    @staticmethod
    def compute_ablation_contributions(
        full_detection: dict[str, bool],
        per_sensor_detection: dict[str, dict[str, bool]],
    ) -> dict[str, float]:
        """Compute each sensor's marginal contribution to detection.

        Args:
            full_detection: {test_case_id: detected} with all sensors active
            per_sensor_detection: {sensor: {test_case_id: detected}} with only that sensor
        """
        if not full_detection:
            return {}

        total_tests = len(full_detection)
        full_detected = sum(1 for v in full_detection.values() if v)

        contributions: dict[str, float] = {}
        for sensor, sensor_results in per_sensor_detection.items():
            sensor_detected = sum(
                1 for tc, det in sensor_results.items()
                if det and tc in full_detection
            )
            contributions[sensor] = sensor_detected / total_tests if total_tests > 0 else 0.0

        return contributions

    @staticmethod
    def detection_probability(
        detections_per_test: dict[str, list[str]],
    ) -> float:
        """P(detection | all sensors active) = fraction of tests detected by at least one sensor.

        Args:
            detections_per_test: {test_case_id: [list of sensors that detected it]}
        """
        if not detections_per_test:
            return 0.0
        detected = sum(1 for sensors in detections_per_test.values() if sensors)
        return detected / len(detections_per_test)


def compute_full_report(
    runs_data: list[dict[str, Any]],
    sensors: list[str],
) -> StatisticalReport:
    """Compute complete statistical report from raw run data.

    Args:
        runs_data: list of run dicts, each with:
            - "test_results": list of {test_case_id, sensor, detected, ground_truth}
        sensors: list of sensor names
    """
    engine = StatisticalEngine()
    report = StatisticalReport(sensors=sensors)

    all_test_results: list[dict] = []
    for run in runs_data:
        all_test_results.extend(run.get("test_results", []))

    test_cases = sorted({r["test_case_id"] for r in all_test_results})
    report.sample_size = len(test_cases)

    detection_matrix: dict[str, dict[str, bool]] = {}
    for tc in test_cases:
        detection_matrix[tc] = {}
        for sensor in sensors:
            matching = [
                r for r in all_test_results
                if r["test_case_id"] == tc and r.get("sensor") == sensor
            ]
            detection_matrix[tc][sensor] = any(r.get("detected") for r in matching)

    report.sensor_comparison = engine.chi_squared_sensor_comparison(detection_matrix)

    for sensor in sensors:
        detected = sum(1 for tc in test_cases if detection_matrix[tc].get(sensor, False))
        total = len(test_cases)
        report.wilson_intervals[sensor] = engine.wilson_confidence_interval(detected, total)

    for i, s_a in enumerate(sensors):
        for s_b in sensors[i + 1:]:
            a_det = sum(1 for tc in test_cases if detection_matrix[tc].get(s_a, False))
            a_miss = len(test_cases) - a_det
            b_det = sum(1 for tc in test_cases if detection_matrix[tc].get(s_b, False))
            b_miss = len(test_cases) - b_det
            result = engine.fisher_exact_test((a_det, a_miss), (b_det, b_miss))
            result.test_name = f"{s_a} vs {s_b}"
            report.fisher_pairwise.append(result)

    if len(runs_data) >= 2:
        binary_rows: list[list[int]] = []
        for tc in test_cases:
            row = []
            for run_idx, run in enumerate(runs_data):
                run_results = run.get("test_results", [])
                detected = any(
                    r.get("detected") for r in run_results
                    if r["test_case_id"] == tc
                )
                row.append(1 if detected else 0)
            binary_rows.append(row)
        report.cochrans_q = engine.cochrans_q_test(binary_rows)

    for i, s_a in enumerate(sensors):
        for s_b in sensors[i + 1:]:
            set_a = {tc for tc in test_cases if detection_matrix[tc].get(s_a, False)}
            set_b = {tc for tc in test_cases if detection_matrix[tc].get(s_b, False)}
            key = f"{s_a}_vs_{s_b}"
            report.jaccard_similarities[key] = engine.jaccard_similarity(set_a, set_b)

    detections_per_test: dict[str, list[str]] = {}
    for tc in test_cases:
        detecting_sensors = [s for s in sensors if detection_matrix[tc].get(s, False)]
        detections_per_test[tc] = detecting_sensors
    report.detection_probability = engine.detection_probability(detections_per_test)

    return report
