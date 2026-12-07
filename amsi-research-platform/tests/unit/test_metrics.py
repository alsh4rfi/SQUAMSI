"""Unit tests for MetricsCalculator — verified against hand-calculated values."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from analysis.metrics import ConfusionMatrix, MetricsCalculator


class TestPrecision:
    def test_perfect_detection(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=50, fn=0)
        assert MetricsCalculator.precision(cm) == 1.0

    def test_all_false_positives(self):
        cm = ConfusionMatrix(tp=0, fp=50, tn=0, fn=0)
        assert MetricsCalculator.precision(cm) == 0.0

    def test_mixed_case(self):
        cm = ConfusionMatrix(tp=40, fp=10, tn=45, fn=5)
        assert MetricsCalculator.precision(cm) == pytest.approx(40 / 50, rel=1e-9)

    def test_zero_denominator_no_predictions(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=50, fn=50)
        assert MetricsCalculator.precision(cm) is None


class TestRecall:
    def test_perfect_detection(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=50, fn=0)
        assert MetricsCalculator.recall(cm) == 1.0

    def test_no_detection(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=50, fn=50)
        assert MetricsCalculator.recall(cm) == 0.0

    def test_mixed_case(self):
        cm = ConfusionMatrix(tp=40, fp=10, tn=45, fn=5)
        assert MetricsCalculator.recall(cm) == pytest.approx(40 / 45, rel=1e-9)

    def test_zero_denominator_no_positives(self):
        cm = ConfusionMatrix(tp=0, fp=10, tn=50, fn=0)
        assert MetricsCalculator.recall(cm) is None


class TestSpecificity:
    def test_perfect(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=50, fn=0)
        assert MetricsCalculator.specificity(cm) == 1.0

    def test_no_true_negatives(self):
        cm = ConfusionMatrix(tp=50, fp=50, tn=0, fn=0)
        assert MetricsCalculator.specificity(cm) == 0.0

    def test_mixed_case(self):
        cm = ConfusionMatrix(tp=40, fp=10, tn=45, fn=5)
        assert MetricsCalculator.specificity(cm) == pytest.approx(45 / 55, rel=1e-9)

    def test_zero_denominator(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=0, fn=0)
        assert MetricsCalculator.specificity(cm) is None


class TestF1Score:
    def test_perfect(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=50, fn=0)
        assert MetricsCalculator.f1_score(cm) == 1.0

    def test_no_predictions_and_no_recall(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=50, fn=50)
        assert MetricsCalculator.f1_score(cm) is None

    def test_mixed_case(self):
        cm = ConfusionMatrix(tp=40, fp=10, tn=45, fn=5)
        p = 40 / 50
        r = 40 / 45
        expected = 2 * p * r / (p + r)
        assert MetricsCalculator.f1_score(cm) == pytest.approx(expected, rel=1e-9)

    def test_precision_undefined_yields_none(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=50, fn=50)
        assert MetricsCalculator.f1_score(cm) is None


class TestAccuracy:
    def test_perfect(self):
        cm = ConfusionMatrix(tp=50, fp=0, tn=50, fn=0)
        assert MetricsCalculator.accuracy(cm) == 1.0

    def test_all_wrong(self):
        cm = ConfusionMatrix(tp=0, fp=50, tn=0, fn=50)
        assert MetricsCalculator.accuracy(cm) == 0.0

    def test_mixed_case(self):
        cm = ConfusionMatrix(tp=40, fp=10, tn=45, fn=5)
        assert MetricsCalculator.accuracy(cm) == pytest.approx(85 / 100, rel=1e-9)

    def test_zero_total(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=0, fn=0)
        assert MetricsCalculator.accuracy(cm) is None


class TestSingleEvent:
    def test_single_tp(self):
        cm = ConfusionMatrix(tp=1, fp=0, tn=0, fn=0)
        assert MetricsCalculator.precision(cm) == 1.0
        assert MetricsCalculator.recall(cm) == 1.0
        assert MetricsCalculator.f1_score(cm) == 1.0

    def test_single_fp(self):
        cm = ConfusionMatrix(tp=0, fp=1, tn=0, fn=0)
        assert MetricsCalculator.precision(cm) == 0.0
        assert MetricsCalculator.recall(cm) is None

    def test_single_fn(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=0, fn=1)
        assert MetricsCalculator.precision(cm) is None
        assert MetricsCalculator.recall(cm) == 0.0

    def test_single_tn(self):
        cm = ConfusionMatrix(tp=0, fp=0, tn=1, fn=0)
        assert MetricsCalculator.specificity(cm) == 1.0


class TestComputeAll:
    def test_report_contains_all_fields(self):
        from analysis.metrics import DetectionResult
        results = [
            DetectionResult(test_case_id="t1", ground_truth="positive", detected=True),
            DetectionResult(test_case_id="t2", ground_truth="positive", detected=False),
            DetectionResult(test_case_id="t3", ground_truth="negative", detected=False),
        ]
        report = MetricsCalculator.compute_all(results)
        assert report.confusion_matrix.tp == 1
        assert report.confusion_matrix.fn == 1
        assert report.confusion_matrix.tn == 1
        assert report.precision is not None
        assert report.recall is not None
        assert report.accuracy is not None
        assert report.scope == "experiment-level"

    def test_empty_results(self):
        report = MetricsCalculator.compute_all([])
        assert report.confusion_matrix.total == 0
        assert report.precision is None
        assert report.recall is None
        assert report.accuracy is None


class TestConfusionMatrix:
    def test_total(self):
        cm = ConfusionMatrix(tp=10, fp=5, tn=20, fn=3)
        assert cm.total == 38

    def test_as_dict(self):
        cm = ConfusionMatrix(tp=10, fp=5, tn=20, fn=3)
        d = cm.as_dict()
        assert d == {"tp": 10, "fp": 5, "tn": 20, "fn": 3}

    def test_frozen(self):
        cm = ConfusionMatrix(tp=10, fp=5, tn=20, fn=3)
        with pytest.raises(AttributeError):
            cm.tp = 99
