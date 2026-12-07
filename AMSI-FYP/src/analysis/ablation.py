"""Ablation analysis – remove one detection signal at a time and measure impact.

Each 'feature' is a sensor or correlation rule whose contribution we want
to quantify.  The analyser re-evaluates the same labelled dataset with that
feature removed, then compares the resulting metrics to the full-feature
baseline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

from src.analysis.metrics import (
    ConfusionMatrix,
    DetectionResult,
    MetricReport,
    MetricsCalculator,
)


@dataclass
class AblationResult:
    removed_feature: str
    baseline: MetricReport
    ablated: MetricReport

    @property
    def delta_tp(self) -> int:
        return self.ablated.confusion_matrix.tp - self.baseline.confusion_matrix.tp

    @property
    def delta_fp(self) -> int:
        return self.ablated.confusion_matrix.fp - self.baseline.confusion_matrix.fp

    @property
    def delta_fn(self) -> int:
        return self.ablated.confusion_matrix.fn - self.baseline.confusion_matrix.fn

    @property
    def recall_drop(self) -> Optional[float]:
        if self.baseline.recall is None or self.ablated.recall is None:
            return None
        return self.baseline.recall - self.ablated.recall

    @property
    def precision_change(self) -> Optional[float]:
        if self.baseline.precision is None or self.ablated.precision is None:
            return None
        return self.ablated.precision - self.baseline.precision

    @property
    def f1_drop(self) -> Optional[float]:
        if self.baseline.f1 is None or self.ablated.f1 is None:
            return None
        return self.baseline.f1 - self.ablated.f1


@dataclass
class AblationReport:
    baseline: MetricReport
    results: list[AblationResult] = field(default_factory=list)

    def ranked_by_recall_impact(self) -> list[AblationResult]:
        """Features sorted by how much recall drops when removed (biggest drop first)."""
        return sorted(
            self.results,
            key=lambda r: r.recall_drop if r.recall_drop is not None else 0.0,
            reverse=True,
        )

    def ranked_by_f1_impact(self) -> list[AblationResult]:
        return sorted(
            self.results,
            key=lambda r: r.f1_drop if r.f1_drop is not None else 0.0,
            reverse=True,
        )


class AblationAnalyzer:
    """Run leave-one-out ablation on sensor features.

    ``features`` maps a feature name to the set of test-case IDs it
    contributed a detection to.  The baseline is the full set of results.
    When a feature is removed, any detection it was the *sole* contributor
    to becomes a miss.
    """

    def __init__(
        self,
        results: Sequence[DetectionResult],
        feature_detections: dict[str, set[str]],
    ) -> None:
        self._results = list(results)
        self._features = dict(feature_detections)

    def _remove_feature(self, feature: str) -> list[DetectionResult]:
        """Return results with *feature*'s unique detections turned into misses."""
        solo_ids = self._features.get(feature, set()).copy()
        for other_feature, ids in self._features.items():
            if other_feature != feature:
                solo_ids -= ids

        ablated: list[DetectionResult] = []
        for r in self._results:
            if r.test_case_id in solo_ids and r.detected:
                ablated.append(
                    DetectionResult(
                        test_case_id=r.test_case_id,
                        ground_truth=r.ground_truth,
                        detected=False,
                        sensor=r.sensor,
                        detection_timestamp=r.detection_timestamp,
                        event_timestamp=r.event_timestamp,
                        collection_status=r.collection_status,
                    )
                )
            else:
                ablated.append(r)
        return ablated

    def run(self) -> AblationReport:
        baseline = MetricsCalculator.compute_all(self._results)
        report = AblationReport(baseline=baseline)

        for feature in sorted(self._features):
            ablated_results = self._remove_feature(feature)
            ablated_metrics = MetricsCalculator.compute_all(
                ablated_results, scope=f"ablation:without-{feature}"
            )
            report.results.append(
                AblationResult(
                    removed_feature=feature,
                    baseline=baseline,
                    ablated=ablated_metrics,
                )
            )

        return report
