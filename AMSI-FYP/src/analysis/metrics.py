"""Detection metrics calculator with explicit denominator handling.

Terminology
-----------
- **Event-level**: each normalised event is one observation.
- **Experiment-level**: each test-case execution is one observation;
  a test case that emits ten events still counts as one experiment.

Every metric documents its denominator so callers know exactly what
is being divided.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional, Sequence


@dataclass(frozen=True)
class ConfusionMatrix:
    """Immutable confusion-matrix counts for a single evaluation run."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    def as_dict(self) -> dict[str, int]:
        return {"tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn}


@dataclass
class DetectionResult:
    """One test-case outcome paired with ground truth."""

    test_case_id: str
    ground_truth: str          # "positive" or "negative"
    detected: bool
    sensor: str = ""
    detection_timestamp: Optional[datetime] = None
    event_timestamp: Optional[datetime] = None
    collection_status: str = "ok"  # "ok" | "failed" | "unavailable"


@dataclass
class LatencyMeasurement:
    test_case_id: str
    sensor: str
    event_time: datetime
    detection_time: datetime

    @property
    def latency(self) -> timedelta:
        return self.detection_time - self.event_time


@dataclass
class MetricReport:
    """Full metric report for one evaluation scope."""

    confusion_matrix: ConfusionMatrix
    precision: Optional[float]
    recall: Optional[float]
    specificity: Optional[float]
    f1: Optional[float]
    accuracy: Optional[float]
    scope: str = "experiment-level"
    denominator_notes: dict[str, str] = field(default_factory=dict)


class MetricsCalculator:
    """Compute detection-quality metrics from labelled results.

    All public methods accept the same ``results`` sequence so the caller
    decides whether to pass event-level or experiment-level observations.
    """

    # ------------------------------------------------------------------
    # Confusion matrix
    # ------------------------------------------------------------------

    @staticmethod
    def build_confusion_matrix(results: Sequence[DetectionResult]) -> ConfusionMatrix:
        """Build a confusion matrix from labelled results.

        Denominator: len(results) – each element is one observation.
        """
        tp = fp = tn = fn = 0
        for r in results:
            is_positive = r.ground_truth == "positive"
            if is_positive and r.detected:
                tp += 1
            elif is_positive and not r.detected:
                fn += 1
            elif not is_positive and r.detected:
                fp += 1
            else:
                tn += 1
        return ConfusionMatrix(tp=tp, fp=fp, tn=tn, fn=fn)

    # ------------------------------------------------------------------
    # Primary metrics (return None on undefined denominator)
    # ------------------------------------------------------------------

    @staticmethod
    def precision(cm: ConfusionMatrix) -> Optional[float]:
        """TP / (TP + FP).  Denominator: predicted positives."""
        denom = cm.tp + cm.fp
        return cm.tp / denom if denom > 0 else None

    @staticmethod
    def recall(cm: ConfusionMatrix) -> Optional[float]:
        """TP / (TP + FN).  Denominator: actual positives."""
        denom = cm.tp + cm.fn
        return cm.tp / denom if denom > 0 else None

    @staticmethod
    def specificity(cm: ConfusionMatrix) -> Optional[float]:
        """TN / (TN + FP).  Denominator: actual negatives."""
        denom = cm.tn + cm.fp
        return cm.tn / denom if denom > 0 else None

    @staticmethod
    def f1_score(cm: ConfusionMatrix) -> Optional[float]:
        """2 * P * R / (P + R).  Undefined when precision or recall is undefined."""
        p = MetricsCalculator.precision(cm)
        r = MetricsCalculator.recall(cm)
        if p is None or r is None:
            return None
        denom = p + r
        return (2 * p * r / denom) if denom > 0 else None

    @staticmethod
    def accuracy(cm: ConfusionMatrix) -> Optional[float]:
        """(TP + TN) / (TP + TN + FP + FN).  Denominator: all observations."""
        denom = cm.total
        return (cm.tp + cm.tn) / denom if denom > 0 else None

    # ------------------------------------------------------------------
    # Aggregate report
    # ------------------------------------------------------------------

    @classmethod
    def compute_all(
        cls,
        results: Sequence[DetectionResult],
        scope: str = "experiment-level",
    ) -> MetricReport:
        cm = cls.build_confusion_matrix(results)
        return MetricReport(
            confusion_matrix=cm,
            precision=cls.precision(cm),
            recall=cls.recall(cm),
            specificity=cls.specificity(cm),
            f1=cls.f1_score(cm),
            accuracy=cls.accuracy(cm),
            scope=scope,
            denominator_notes={
                "precision": "predicted positives (TP + FP)",
                "recall": "actual positives (TP + FN)",
                "specificity": "actual negatives (TN + FP)",
                "f1": "harmonic mean of precision and recall",
                "accuracy": "all observations (TP + TN + FP + FN)",
            },
        )

    # ------------------------------------------------------------------
    # Detection latency
    # ------------------------------------------------------------------

    @staticmethod
    def detection_latency(
        measurements: Sequence[LatencyMeasurement],
    ) -> dict[str, Optional[float]]:
        """Per-sensor mean detection latency in seconds.

        Denominator per sensor: count of measurements with both timestamps.
        Returns ``None`` for a sensor with no valid measurements.
        """
        from collections import defaultdict

        buckets: dict[str, list[float]] = defaultdict(list)
        for m in measurements:
            secs = m.latency.total_seconds()
            if secs >= 0:
                buckets[m.sensor].append(secs)

        return {
            sensor: (sum(vals) / len(vals)) if vals else None
            for sensor, vals in buckets.items()
        }

    # ------------------------------------------------------------------
    # Collection completeness
    # ------------------------------------------------------------------

    @staticmethod
    def event_collection_completeness(
        results: Sequence[DetectionResult],
    ) -> float:
        """Fraction of results with collection_status == 'ok'.

        Denominator: len(results).
        """
        if not results:
            return 0.0
        ok = sum(1 for r in results if r.collection_status == "ok")
        return ok / len(results)

    # ------------------------------------------------------------------
    # Per-sensor and combined coverage
    # ------------------------------------------------------------------

    @staticmethod
    def per_sensor_coverage(
        results: Sequence[DetectionResult],
    ) -> dict[str, Optional[float]]:
        """Detection rate per sensor across actual positives only.

        Denominator per sensor: actual positives seen by that sensor.
        """
        from collections import defaultdict

        positives: dict[str, int] = defaultdict(int)
        detected: dict[str, int] = defaultdict(int)

        for r in results:
            if r.ground_truth == "positive":
                positives[r.sensor] += 1
                if r.detected:
                    detected[r.sensor] += 1

        return {
            sensor: (detected[sensor] / positives[sensor]) if positives[sensor] > 0 else None
            for sensor in positives
        }

    @staticmethod
    def combined_sensor_coverage(
        results: Sequence[DetectionResult],
    ) -> Optional[float]:
        """Fraction of positive test cases detected by *any* sensor.

        Groups by test_case_id.  Denominator: distinct positive test cases.
        """
        from collections import defaultdict

        cases: dict[str, bool] = defaultdict(lambda: False)
        positive_ids: set[str] = set()

        for r in results:
            if r.ground_truth == "positive":
                positive_ids.add(r.test_case_id)
                if r.detected:
                    cases[r.test_case_id] = True

        if not positive_ids:
            return None
        return sum(1 for cid in positive_ids if cases.get(cid, False)) / len(positive_ids)

    # ------------------------------------------------------------------
    # Duplicate and failure counts
    # ------------------------------------------------------------------

    @staticmethod
    def duplicate_event_rate(event_ids: Sequence[str]) -> float:
        """Fraction of event IDs that appear more than once.

        Denominator: total event count.
        """
        if not event_ids:
            return 0.0
        from collections import Counter

        counts = Counter(event_ids)
        dupes = sum(c - 1 for c in counts.values() if c > 1)
        return dupes / len(event_ids)

    @staticmethod
    def collection_failure_count(
        results: Sequence[DetectionResult],
    ) -> int:
        return sum(1 for r in results if r.collection_status == "failed")
