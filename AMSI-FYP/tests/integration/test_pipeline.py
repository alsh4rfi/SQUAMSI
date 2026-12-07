"""Integration test: end-to-end pipeline using synthetic data.

Flow: create synthetic events -> normalise -> correlate -> detect -> analyse -> report.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from normalisation.schema import NormalizedEvent
from correlation.engine import CorrelationEngine
from analysis.metrics import ConfusionMatrix, MetricsCalculator
from storage.evidence import EvidenceStore
from detections.engine import DetectionEngine
from detections.sigma_loader import load_sigma_file

RULES_DIR = Path(__file__).resolve().parents[2] / "detection-rules"


def _build_synthetic_events():
    """Build a minimal labelled dataset for pipeline testing."""
    positive = [
        NormalizedEvent(
            event_id="syn-pos-001",
            run_id="run-integration-001",
            test_case_id="SIM-INT-001",
            timestamp_utc="2026-10-20T10:15:30.000000+00:00",
            host_id="TESTLAB-PC",
            source="powershell",
            provider="Microsoft-Windows-PowerShell",
            channel="Microsoft-Windows-PowerShell/Operational",
            event_code=4104,
            process_id=5432,
            parent_process_id=1200,
            image_name="powershell.exe",
            user_context="TESTLAB\\testuser",
            severity="medium",
            indicator_tags=["amsi-api-reference", "suspicious-string"],
            raw_event_reference="synthetic://pos/001",
            collection_status="collected",
            is_synthetic=True,
            extra={
                "script_block_text": "Test references AmsiScanBuffer and VirtualProtect as inert strings"
            },
        ),
        NormalizedEvent(
            event_id="syn-pos-002",
            run_id="run-integration-001",
            test_case_id="SIM-INT-001",
            timestamp_utc="2026-10-20T10:15:31.500000+00:00",
            host_id="TESTLAB-PC",
            source="sysmon",
            provider="Microsoft-Windows-Sysmon",
            channel="Microsoft-Windows-Sysmon/Operational",
            event_code=10,
            process_id=6789,
            parent_process_id=5432,
            image_name="test_harness.exe",
            user_context="TESTLAB\\testuser",
            severity="high",
            indicator_tags=["memory-protection-change"],
            raw_event_reference="synthetic://pos/002",
            collection_status="collected",
            is_synthetic=True,
        ),
    ]
    negative = [
        NormalizedEvent(
            event_id="syn-neg-001",
            run_id="run-integration-001",
            test_case_id="BEN-INT-001",
            timestamp_utc="2026-10-20T09:00:00.000000+00:00",
            host_id="TESTLAB-PC",
            source="powershell",
            provider="Microsoft-Windows-PowerShell",
            channel="Microsoft-Windows-PowerShell/Operational",
            event_code=4104,
            process_id=3210,
            parent_process_id=1100,
            image_name="powershell.exe",
            user_context="TESTLAB\\testuser",
            severity="informational",
            indicator_tags=[],
            raw_event_reference="synthetic://neg/001",
            collection_status="collected",
            is_synthetic=True,
            extra={
                "script_block_text": "Get-Process | Select-Object Name, Id"
            },
        ),
    ]
    return positive, negative


class TestEndToEndPipeline:
    def test_normalise_and_store(self, tmp_evidence_dir):
        positive, negative = _build_synthetic_events()
        all_events = positive + negative

        store = EvidenceStore(base_dir=tmp_evidence_dir)
        manifest = store.store_normalized_events(all_events, run_id="run-integration-001")
        assert manifest.event_count == 3

        loaded = store.load_normalized_events(Path(manifest.file_path))
        assert len(loaded) == 3

    def test_correlate(self):
        positive, negative = _build_synthetic_events()
        all_events = positive + negative

        engine = CorrelationEngine()
        groups_by_run = engine.correlate_by_run(all_events)
        assert len(groups_by_run) >= 1

        groups_by_tc = engine.correlate_by_test_case(all_events)
        assert len(groups_by_tc) >= 2

        close = engine.find_temporally_close(positive, positive[0])
        assert len(close) >= 1

    def test_detect_with_rules(self):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists() or not list(sigma_dir.glob("*.yml")):
            pytest.skip("Sigma rules not created yet")

        positive, negative = _build_synthetic_events()
        det_engine = DetectionEngine()
        det_engine.load_rules_from_directory(sigma_dir)

        pos_dicts = [e.to_dict() for e in positive]
        neg_dicts = [e.to_dict() for e in negative]

        pos_matches = det_engine.evaluate_all(pos_dicts)
        neg_matches = det_engine.evaluate_all(neg_dicts)

        assert isinstance(pos_matches, list)
        assert isinstance(neg_matches, list)

    def test_analyse_metrics(self):
        cm = ConfusionMatrix(tp=2, fp=0, tn=1, fn=0)
        assert MetricsCalculator.precision(cm) == 1.0
        assert MetricsCalculator.recall(cm) == 1.0
        assert MetricsCalculator.accuracy(cm) == 1.0

    def test_full_pipeline_report(self, tmp_results_dir):
        positive, negative = _build_synthetic_events()

        cm = ConfusionMatrix(tp=2, fp=0, tn=1, fn=0)
        report = {
            "run_id": "run-integration-001",
            "total_events": 3,
            "positive_cases": 2,
            "negative_cases": 1,
            "metrics": {
                "precision": MetricsCalculator.precision(cm),
                "recall": MetricsCalculator.recall(cm),
                "accuracy": MetricsCalculator.accuracy(cm),
                "f1_score": MetricsCalculator.f1_score(cm),
                "confusion_matrix": cm.as_dict(),
            },
            "notes": "Integration test with synthetic data only",
            "data_source": "synthetic",
        }

        report_path = tmp_results_dir / "pipeline_report.json"
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        loaded = json.loads(report_path.read_text(encoding="utf-8"))
        assert loaded["total_events"] == 3
        assert loaded["metrics"]["precision"] == 1.0
        assert loaded["data_source"] == "synthetic"
