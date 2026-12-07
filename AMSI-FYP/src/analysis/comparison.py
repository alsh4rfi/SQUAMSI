"""Sensor comparison analysis.

Compares detection results across telemetry sources for the same
set of test cases.  Produces per-sensor metrics, combined metrics,
overlap analysis, and unique-contribution rankings.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional, Sequence

from src.analysis.metrics import (
    ConfusionMatrix,
    DetectionResult,
    MetricsCalculator,
    MetricReport,
)


@dataclass
class SensorOverlap:
    """Which sensors detected which positive test cases."""

    sensor_sets: dict[str, set[str]] = field(default_factory=dict)
    all_positive_ids: set[str] = field(default_factory=set)

    def detected_by_all(self) -> set[str]:
        if not self.sensor_sets:
            return set()
        return set.intersection(*self.sensor_sets.values())

    def detected_by_any(self) -> set[str]:
        if not self.sensor_sets:
            return set()
        return set.union(*self.sensor_sets.values())

    def detected_by_none(self) -> set[str]:
        return self.all_positive_ids - self.detected_by_any()

    def unique_to(self, sensor: str) -> set[str]:
        """Test cases detected *only* by this sensor."""
        if sensor not in self.sensor_sets:
            return set()
        others = set()
        for s, ids in self.sensor_sets.items():
            if s != sensor:
                others |= ids
        return self.sensor_sets[sensor] - others

    def pairwise_overlap(self) -> dict[tuple[str, str], set[str]]:
        sensors = sorted(self.sensor_sets)
        result: dict[tuple[str, str], set[str]] = {}
        for i, a in enumerate(sensors):
            for b in sensors[i + 1 :]:
                result[(a, b)] = self.sensor_sets[a] & self.sensor_sets[b]
        return result


@dataclass
class SensorReport:
    sensor: str
    metric_report: MetricReport
    detected_positive_ids: set[str]
    unique_detections: set[str]


@dataclass
class ComparisonReport:
    sensor_reports: list[SensorReport]
    combined_report: MetricReport
    overlap: SensorOverlap
    total_positive_cases: int
    total_negative_cases: int


class SensorComparison:
    """Compare detection capability across sensors."""

    def __init__(self, results: Sequence[DetectionResult]) -> None:
        self._results = list(results)
        self._by_sensor: dict[str, list[DetectionResult]] = defaultdict(list)
        for r in self._results:
            self._by_sensor[r.sensor].append(r)

    @property
    def sensors(self) -> list[str]:
        return sorted(self._by_sensor)

    def per_sensor_metrics(self) -> dict[str, MetricReport]:
        out: dict[str, MetricReport] = {}
        for sensor, sub in self._by_sensor.items():
            out[sensor] = MetricsCalculator.compute_all(sub, scope=f"experiment-level:{sensor}")
        return out

    def combined_metrics(self) -> MetricReport:
        """Metrics when a test case is 'detected' if *any* sensor flagged it.

        Groups by test_case_id; one synthetic DetectionResult per case.
        """
        positive_detected: dict[str, bool] = defaultdict(lambda: False)
        truth_map: dict[str, str] = {}

        for r in self._results:
            truth_map[r.test_case_id] = r.ground_truth
            if r.detected:
                positive_detected[r.test_case_id] = True

        combined = [
            DetectionResult(
                test_case_id=cid,
                ground_truth=gt,
                detected=positive_detected.get(cid, False),
                sensor="combined",
            )
            for cid, gt in truth_map.items()
        ]
        return MetricsCalculator.compute_all(combined, scope="experiment-level:combined")

    def overlap_analysis(self) -> SensorOverlap:
        overlap = SensorOverlap()
        for sensor, sub in self._by_sensor.items():
            detected_ids = {r.test_case_id for r in sub if r.ground_truth == "positive" and r.detected}
            overlap.sensor_sets[sensor] = detected_ids
        overlap.all_positive_ids = {
            r.test_case_id for r in self._results if r.ground_truth == "positive"
        }
        return overlap

    def full_comparison(self) -> ComparisonReport:
        per_sensor = self.per_sensor_metrics()
        overlap = self.overlap_analysis()

        sensor_reports = []
        for sensor in self.sensors:
            detected_ids = overlap.sensor_sets.get(sensor, set())
            sensor_reports.append(
                SensorReport(
                    sensor=sensor,
                    metric_report=per_sensor[sensor],
                    detected_positive_ids=detected_ids,
                    unique_detections=overlap.unique_to(sensor),
                )
            )

        all_positive = {r.test_case_id for r in self._results if r.ground_truth == "positive"}
        all_negative = {r.test_case_id for r in self._results if r.ground_truth == "negative"}

        return ComparisonReport(
            sensor_reports=sensor_reports,
            combined_report=self.combined_metrics(),
            overlap=overlap,
            total_positive_cases=len(all_positive),
            total_negative_cases=len(all_negative),
        )
