"""Unit tests for detection rule loading, parsing, and evaluation."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from detections.engine import DetectionEngine
from detections.sigma_loader import load_sigma_file, load_sigma_directory
from detections.rule import DetectionRule, RuleMatch, RuleType

RULES_DIR = Path(__file__).resolve().parents[2] / "detection-rules"


class TestSigmaRuleLoading:
    def test_load_valid_rule(self):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists():
            pytest.skip("Sigma rules directory not present")
        yml_files = list(sigma_dir.glob("*.yml"))
        if not yml_files:
            pytest.skip("No sigma rule files yet")
        rule = load_sigma_file(yml_files[0])
        assert rule.title is not None
        assert rule.rule_id is not None
        assert rule.query is not None

    def test_load_nonexistent_raises(self):
        with pytest.raises(FileNotFoundError):
            load_sigma_file(Path("/nonexistent/rule.yml"))

    def test_load_all_sigma_rules(self):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists() or not list(sigma_dir.glob("*.yml")):
            pytest.skip("No sigma rules yet")
        rules = load_sigma_directory(sigma_dir)
        assert len(rules) > 0
        for rule in rules:
            assert rule.title is not None


class TestDetectionEngine:
    def test_engine_load_and_evaluate(self):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists() or not list(sigma_dir.glob("*.yml")):
            pytest.skip("No sigma rules yet")
        engine = DetectionEngine()
        count = engine.load_rules_from_directory(sigma_dir)
        assert count > 0

        events = [
            {
                "event_id": "evt-001",
                "source": "eventlog",
                "channel": "Microsoft-Windows-PowerShell/Operational",
                "event_code": 4104,
                "process_id": 5432,
                "image_name": "powershell.exe",
                "timestamp_utc": "2026-10-20T10:15:30.000Z",
                "script_block_text": "Test references AmsiScanBuffer as inert string",
            },
        ]
        matches = engine.evaluate_all(events)
        assert isinstance(matches, list)

    def test_engine_empty_events(self):
        engine = DetectionEngine()
        rule = DetectionRule(
            rule_id="test-001",
            title="Test Rule",
            description="Test",
            threat_behaviour="test",
            query="condition: selection\nselection.field: value",
        )
        engine.add_rule(rule)
        matches = engine.evaluate_all([])
        assert matches == []


class TestRuleEvaluationPositive:
    def test_suspicious_event_evaluated(self, positive_events):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists() or not list(sigma_dir.glob("*.yml")):
            pytest.skip("No sigma rules yet")
        engine = DetectionEngine()
        engine.load_rules_from_directory(sigma_dir)

        events_as_dicts = [dict(fixture) for fixture in positive_events]
        matches = engine.evaluate_all(events_as_dicts)
        assert isinstance(matches, list)


class TestRuleEvaluationNegative:
    def test_benign_events_evaluated(self, negative_events):
        sigma_dir = RULES_DIR / "sigma"
        if not sigma_dir.exists() or not list(sigma_dir.glob("*.yml")):
            pytest.skip("No sigma rules yet")
        engine = DetectionEngine()
        engine.load_rules_from_directory(sigma_dir)

        events_as_dicts = [dict(fixture) for fixture in negative_events]
        matches = engine.evaluate_all(events_as_dicts)
        assert isinstance(matches, list)


class TestRuleMatch:
    def test_match_fields(self):
        m = RuleMatch(
            rule_id="test-001",
            event_id="evt-001",
            matched_fields={"script_block_text": "AmsiScanBuffer"},
            confidence=0.9,
            evidence_summary="test match",
        )
        assert m.rule_id == "test-001"
        assert "script_block_text" in m.matched_fields


class TestValidationReport:
    def test_report_structure(self):
        engine = DetectionEngine()
        rule = DetectionRule(
            rule_id="test-001",
            title="Test Rule",
            description="Test",
            threat_behaviour="test",
        )
        engine.add_rule(rule)
        report = engine.get_validation_report()
        assert "total_rules" in report
        assert report["total_rules"] == 1
