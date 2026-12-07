"""Unit tests for the event correlation engine."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from correlation.engine import CorrelationEngine, PIDReuseWarning
from normalisation.schema import NormalizedEvent


def _make_event(**overrides):
    defaults = {
        "event_id": "evt-000",
        "run_id": "run-test",
        "test_case_id": "TC-000",
        "timestamp_utc": "2026-10-20T10:15:30.000000+00:00",
        "host_id": "TESTLAB-PC",
        "source": "eventlog",
        "provider": "Microsoft-Windows-PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_code": 4104,
        "process_id": 1000,
        "parent_process_id": 500,
        "image_name": "powershell.exe",
        "user_context": "TESTLAB\\testuser",
        "severity": "informational",
        "indicator_tags": [],
        "raw_event_reference": None,
        "collection_status": "collected",
    }
    defaults.update(overrides)
    return NormalizedEvent(**defaults)


class TestCorrelateByRun:
    def test_groups_by_run_id(self):
        engine = CorrelationEngine()
        evt_a = _make_event(event_id="a", run_id="run-1")
        evt_b = _make_event(event_id="b", run_id="run-2")
        evt_c = _make_event(event_id="c", run_id="run-1")
        groups = engine.correlate_by_run([evt_a, evt_b, evt_c])
        assert len(groups) == 2
        assert len(groups["run-1"]) == 2
        assert len(groups["run-2"]) == 1

    def test_empty_list(self):
        engine = CorrelationEngine()
        groups = engine.correlate_by_run([])
        assert groups == {}


class TestCorrelateByTestCase:
    def test_groups_by_test_case(self):
        engine = CorrelationEngine()
        evt_a = _make_event(event_id="a", test_case_id="TC-001")
        evt_b = _make_event(event_id="b", test_case_id="TC-002")
        evt_c = _make_event(event_id="c", test_case_id="TC-001")
        groups = engine.correlate_by_test_case([evt_a, evt_b, evt_c])
        assert len(groups["TC-001"]) == 2
        assert len(groups["TC-002"]) == 1


class TestBuildGroups:
    def test_groups_contain_events(self):
        engine = CorrelationEngine()
        evt_a = _make_event(event_id="a", run_id="run-1", test_case_id="TC-001",
                            source="eventlog", process_id=100)
        evt_b = _make_event(event_id="b", run_id="run-1", test_case_id="TC-001",
                            source="sysmon", process_id=200)
        groups = engine.build_groups([evt_a, evt_b])
        assert len(groups) >= 1
        assert groups[0].event_count == 2

    def test_missing_sources_flagged(self):
        engine = CorrelationEngine(expected_sources={"eventlog", "sysmon", "defender"})
        evt = _make_event(event_id="a", source="eventlog")
        groups = engine.build_groups([evt])
        assert len(groups) == 1
        assert "sysmon" in groups[0].sources_missing or "defender" in groups[0].sources_missing


class TestTemporalCorrelation:
    def test_find_temporally_close(self):
        engine = CorrelationEngine(timestamp_tolerance_seconds=5.0)
        anchor = _make_event(event_id="anchor", timestamp_utc="2026-10-20T10:15:30.000000+00:00")
        close = _make_event(event_id="close", timestamp_utc="2026-10-20T10:15:31.000000+00:00")
        far = _make_event(event_id="far", timestamp_utc="2026-10-20T10:25:30.000000+00:00")
        result = engine.find_temporally_close([anchor, close, far], anchor)
        assert len(result) == 1
        assert result[0].event_id == "close"

    def test_empty_list(self):
        engine = CorrelationEngine()
        anchor = _make_event(event_id="anchor")
        result = engine.find_temporally_close([], anchor)
        assert result == []


class TestPIDReuse:
    def test_reuse_detected_in_groups(self):
        engine = CorrelationEngine()
        evt_a = _make_event(
            event_id="a", process_id=100,
            timestamp_utc="2026-10-20T10:15:30.000000+00:00",
            image_name="powershell.exe",
        )
        evt_b = _make_event(
            event_id="b", process_id=100,
            timestamp_utc="2026-10-20T12:00:00.000000+00:00",
            image_name="notepad.exe",
        )
        groups = engine.build_groups([evt_a, evt_b])
        assert len(engine.pid_reuse_warnings) >= 1

    def test_no_reuse_same_image(self):
        engine = CorrelationEngine()
        evt_a = _make_event(
            event_id="a", process_id=100,
            timestamp_utc="2026-10-20T10:15:30.000000+00:00",
            image_name="powershell.exe",
        )
        evt_b = _make_event(
            event_id="b", process_id=100,
            timestamp_utc="2026-10-20T10:15:31.000000+00:00",
            image_name="powershell.exe",
        )
        groups = engine.build_groups([evt_a, evt_b])
        assert len(engine.pid_reuse_warnings) == 0
