"""Unit tests for the enhanced EventCorrelator."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from correlation.correlator import (
    CorrelationMode,
    CorrelatedGroup,
    DetectionChain,
    EventCorrelator,
)
from normalisation.schema import NormalizedEvent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_event(**overrides: object) -> NormalizedEvent:
    """Create a NormalizedEvent with sensible defaults."""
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


# ===================================================================
# CorrelationMode enum
# ===================================================================

class TestCorrelationModeEnum:
    def test_values(self):
        assert CorrelationMode.BY_RUN.value == "by_run"
        assert CorrelationMode.BY_TEST_CASE.value == "by_test_case"
        assert CorrelationMode.TEMPORAL.value == "temporal"

    def test_all_modes_in_enum(self):
        modes = {m.value for m in CorrelationMode}
        assert modes == {"by_run", "by_test_case", "temporal"}


# ===================================================================
# BY_RUN correlation
# ===================================================================

class TestCorrelateByRun:
    def test_groups_by_run_id(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", run_id="run-1"),
            _make_event(event_id="b", run_id="run-2"),
            _make_event(event_id="c", run_id="run-1"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_RUN)
        keys = {g.key for g in groups}
        assert keys == {"run-1", "run-2"}
        for g in groups:
            if g.key == "run-1":
                assert g.event_count == 2
            elif g.key == "run-2":
                assert g.event_count == 1

    def test_single_run(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", run_id="run-1"),
            _make_event(event_id="b", run_id="run-1"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_RUN)
        assert len(groups) == 1
        assert groups[0].event_count == 2
        assert groups[0].mode == "by_run"

    def test_empty_events(self):
        correlator = EventCorrelator()
        groups = correlator.correlate([], mode=CorrelationMode.BY_RUN)
        assert groups == []


# ===================================================================
# BY_TEST_CASE correlation
# ===================================================================

class TestCorrelateByTestCase:
    def test_groups_by_test_case_id(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", test_case_id="TC-001"),
            _make_event(event_id="b", test_case_id="TC-002"),
            _make_event(event_id="c", test_case_id="TC-001"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        keys = {g.key for g in groups}
        assert "TC-001" in keys
        assert "TC-002" in keys
        for g in groups:
            if g.key == "TC-001":
                assert g.event_count == 2

    def test_no_test_case_id(self):
        """Events without a test_case_id fall into the __no_test_case__ bucket."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", test_case_id=None),
            _make_event(event_id="b", test_case_id=None),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        assert len(groups) == 1
        assert groups[0].key == "__no_test_case__"
        assert groups[0].event_count == 2

    def test_fallback_to_extra_metadata(self):
        """test_case_id from extra.metadata is used when the field is None."""
        correlator = EventCorrelator()
        evt = _make_event(
            event_id="a",
            test_case_id=None,
            extra={"metadata": {"test_case_id": "TC-FROM-META"}},
        )
        groups = correlator.correlate([evt], mode=CorrelationMode.BY_TEST_CASE)
        assert groups[0].key == "TC-FROM-META"

    def test_empty_events(self):
        correlator = EventCorrelator()
        groups = correlator.correlate([], mode=CorrelationMode.BY_TEST_CASE)
        assert groups == []


# ===================================================================
# TEMPORAL correlation
# ===================================================================

class TestCorrelateTemporally:
    def test_events_within_window_grouped(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", timestamp_utc="2026-10-20T10:00:00+00:00"),
            _make_event(event_id="b", timestamp_utc="2026-10-20T10:00:02+00:00"),
            _make_event(event_id="c", timestamp_utc="2026-10-20T10:00:04+00:00"),
        ]
        groups = correlator.correlate(
            events, mode=CorrelationMode.TEMPORAL, window_seconds=5.0
        )
        assert len(groups) == 1
        assert groups[0].event_count == 3

    def test_events_outside_window_split(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", timestamp_utc="2026-10-20T10:00:00+00:00"),
            _make_event(event_id="b", timestamp_utc="2026-10-20T10:00:01+00:00"),
            _make_event(event_id="c", timestamp_utc="2026-10-20T10:10:00+00:00"),
        ]
        groups = correlator.correlate(
            events, mode=CorrelationMode.TEMPORAL, window_seconds=5.0
        )
        assert len(groups) == 2

    def test_custom_window(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", timestamp_utc="2026-10-20T10:00:00+00:00"),
            _make_event(event_id="b", timestamp_utc="2026-10-20T10:00:08+00:00"),
        ]
        # With a 5-second window they should split.
        groups_narrow = correlator.correlate(
            events, mode=CorrelationMode.TEMPORAL, window_seconds=5.0
        )
        assert len(groups_narrow) == 2

        # With a 10-second window they should merge.
        groups_wide = correlator.correlate(
            events, mode=CorrelationMode.TEMPORAL, window_seconds=10.0
        )
        assert len(groups_wide) == 1

    def test_time_span_computed(self):
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", timestamp_utc="2026-10-20T10:00:00+00:00"),
            _make_event(event_id="b", timestamp_utc="2026-10-20T10:00:03+00:00"),
        ]
        groups = correlator.correlate(
            events, mode=CorrelationMode.TEMPORAL, window_seconds=5.0
        )
        assert len(groups) == 1
        assert groups[0].time_span_seconds == pytest.approx(3.0)

    def test_empty_events(self):
        correlator = EventCorrelator()
        groups = correlator.correlate(
            [], mode=CorrelationMode.TEMPORAL, window_seconds=5.0
        )
        assert groups == []

    def test_single_event(self):
        correlator = EventCorrelator()
        groups = correlator.correlate(
            [_make_event(event_id="solo")],
            mode=CorrelationMode.TEMPORAL,
        )
        assert len(groups) == 1
        assert groups[0].event_count == 1


# ===================================================================
# Cross-sensor summary
# ===================================================================

class TestCrossSensorSummary:
    def test_basic_summary(self):
        correlator = EventCorrelator(expected_sources={"eventlog", "sysmon"})
        events = [
            _make_event(event_id="a", test_case_id="TC-001", source="eventlog"),
            _make_event(event_id="b", test_case_id="TC-001", source="sysmon"),
            _make_event(event_id="c", test_case_id="TC-002", source="eventlog"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        summary = correlator.cross_sensor_summary(groups)

        assert summary["TC-001"]["eventlog"] is True
        assert summary["TC-001"]["sysmon"] is True
        assert summary["TC-002"]["eventlog"] is True
        assert summary["TC-002"]["sysmon"] is False

    def test_expected_sources_included(self):
        """Expected sources appear even if no event uses them."""
        correlator = EventCorrelator(expected_sources={"eventlog", "sysmon", "defender"})
        events = [
            _make_event(event_id="a", test_case_id="TC-001", source="eventlog"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        summary = correlator.cross_sensor_summary(groups)
        assert "defender" in summary["TC-001"]
        assert summary["TC-001"]["defender"] is False

    def test_empty_groups(self):
        correlator = EventCorrelator()
        summary = correlator.cross_sensor_summary([])
        assert summary == {}

    def test_single_sensor(self):
        correlator = EventCorrelator(expected_sources={"eventlog"})
        events = [
            _make_event(event_id="a", test_case_id="TC-001", source="eventlog"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        summary = correlator.cross_sensor_summary(groups)
        assert summary["TC-001"]["eventlog"] is True


# ===================================================================
# Detection chain finding
# ===================================================================

class TestFindDetectionChains:
    def test_chain_across_two_sensors(self):
        """Events sharing a PID across different sensors form a chain."""
        correlator = EventCorrelator()
        events = [
            _make_event(
                event_id="a", source="eventlog", process_id=100,
                parent_process_id=50,
                timestamp_utc="2026-10-20T10:00:00+00:00",
            ),
            _make_event(
                event_id="b", source="sysmon", process_id=100,
                parent_process_id=50,
                timestamp_utc="2026-10-20T10:00:01+00:00",
            ),
        ]
        chains = correlator.find_detection_chains(events)
        assert len(chains) == 1
        assert chains[0].sensors_involved == ["eventlog", "sysmon"]
        assert 100 in chains[0].process_ids
        assert chains[0].time_span_seconds == pytest.approx(1.0)

    def test_chain_via_parent_child(self):
        """Events linked through parent->child PID form a chain."""
        correlator = EventCorrelator()
        events = [
            _make_event(
                event_id="a", source="eventlog", process_id=100,
                parent_process_id=50,
                timestamp_utc="2026-10-20T10:00:00+00:00",
            ),
            _make_event(
                event_id="b", source="sysmon", process_id=200,
                parent_process_id=100,
                timestamp_utc="2026-10-20T10:00:02+00:00",
            ),
        ]
        chains = correlator.find_detection_chains(events)
        assert len(chains) == 1
        assert {100, 200} <= chains[0].process_ids

    def test_min_chain_length(self):
        """Chains shorter than min_chain_length are excluded."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", process_id=100),
            _make_event(event_id="b", source="sysmon", process_id=100),
        ]
        chains = correlator.find_detection_chains(events, min_chain_length=3)
        assert chains == []

    def test_single_sensor_no_chain(self):
        """Events from a single sensor do not form a cross-sensor chain."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", process_id=100),
            _make_event(event_id="b", source="eventlog", process_id=100),
        ]
        chains = correlator.find_detection_chains(events)
        assert chains == []

    def test_no_pid_no_chain(self):
        """Events without process_id produce no chains."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", process_id=None),
            _make_event(event_id="b", source="sysmon", process_id=None),
        ]
        chains = correlator.find_detection_chains(events)
        assert chains == []

    def test_empty_events(self):
        correlator = EventCorrelator()
        assert correlator.find_detection_chains([]) == []

    def test_multiple_independent_chains(self):
        """Disjoint PID clusters produce separate chains."""
        correlator = EventCorrelator()
        events = [
            # Chain 1: PID 100
            _make_event(
                event_id="a1", source="eventlog", process_id=100,
                parent_process_id=50,
                timestamp_utc="2026-10-20T10:00:00+00:00",
            ),
            _make_event(
                event_id="a2", source="sysmon", process_id=100,
                parent_process_id=50,
                timestamp_utc="2026-10-20T10:00:01+00:00",
            ),
            # Chain 2: PID 200
            _make_event(
                event_id="b1", source="eventlog", process_id=200,
                parent_process_id=150,
                timestamp_utc="2026-10-20T10:05:00+00:00",
            ),
            _make_event(
                event_id="b2", source="defender", process_id=200,
                parent_process_id=150,
                timestamp_utc="2026-10-20T10:05:01+00:00",
            ),
        ]
        chains = correlator.find_detection_chains(events)
        assert len(chains) == 2


# ===================================================================
# Jaccard sensor overlap
# ===================================================================

class TestSensorOverlap:
    def test_full_overlap(self):
        """Two sensors detecting the exact same test cases -> J = 1.0."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id="TC-001"),
            _make_event(event_id="b", source="sysmon", test_case_id="TC-001"),
        ]
        overlap = correlator.sensor_overlap(events)
        assert overlap[("eventlog", "sysmon")] == pytest.approx(1.0)

    def test_no_overlap(self):
        """Two sensors detecting completely different test cases -> J = 0.0."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id="TC-001"),
            _make_event(event_id="b", source="sysmon", test_case_id="TC-002"),
        ]
        overlap = correlator.sensor_overlap(events)
        assert overlap[("eventlog", "sysmon")] == pytest.approx(0.0)

    def test_partial_overlap(self):
        """Sensors share one test case out of three total -> J = 1/3."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id="TC-001"),
            _make_event(event_id="b", source="eventlog", test_case_id="TC-002"),
            _make_event(event_id="c", source="sysmon", test_case_id="TC-001"),
            _make_event(event_id="d", source="sysmon", test_case_id="TC-003"),
        ]
        overlap = correlator.sensor_overlap(events)
        # intersection = {TC-001}, union = {TC-001, TC-002, TC-003}
        assert overlap[("eventlog", "sysmon")] == pytest.approx(1.0 / 3.0)

    def test_no_test_case_id_excluded(self):
        """Events without test_case_id are ignored in overlap computation."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id=None),
            _make_event(event_id="b", source="sysmon", test_case_id=None),
        ]
        overlap = correlator.sensor_overlap(events)
        assert overlap == {}

    def test_single_sensor(self):
        """A single sensor has no pair to compare."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id="TC-001"),
        ]
        overlap = correlator.sensor_overlap(events)
        assert overlap == {}

    def test_empty_events(self):
        correlator = EventCorrelator()
        assert correlator.sensor_overlap([]) == {}

    def test_three_sensors(self):
        """Three sensors produce three pairwise entries."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog", test_case_id="TC-001"),
            _make_event(event_id="b", source="sysmon", test_case_id="TC-001"),
            _make_event(event_id="c", source="defender", test_case_id="TC-001"),
        ]
        overlap = correlator.sensor_overlap(events)
        assert len(overlap) == 3
        for key, val in overlap.items():
            assert val == pytest.approx(1.0)


# ===================================================================
# CorrelatedGroup helpers
# ===================================================================

class TestCorrelatedGroupProperties:
    def test_earliest_latest(self):
        grp = CorrelatedGroup(events=[
            _make_event(event_id="a", timestamp_utc="2026-10-20T10:00:00+00:00"),
            _make_event(event_id="b", timestamp_utc="2026-10-20T10:05:00+00:00"),
        ])
        assert grp.earliest() == "2026-10-20T10:00:00+00:00"
        assert grp.latest() == "2026-10-20T10:05:00+00:00"

    def test_earliest_latest_empty(self):
        grp = CorrelatedGroup(events=[])
        assert grp.earliest() is None
        assert grp.latest() is None

    def test_event_count(self):
        grp = CorrelatedGroup(events=[_make_event(), _make_event(event_id="b")])
        assert grp.event_count == 2


# ===================================================================
# Edge cases
# ===================================================================

class TestEdgeCases:
    def test_events_with_no_timestamps(self):
        """Events missing timestamps should not crash temporal correlation."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", timestamp_utc=""),
            _make_event(event_id="b", timestamp_utc=""),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.TEMPORAL)
        # Should produce at least one group without raising.
        assert len(groups) >= 1

    def test_mixed_missing_test_case_ids(self):
        """Mix of events with and without test_case_id."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", test_case_id="TC-001"),
            _make_event(event_id="b", test_case_id=None),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_TEST_CASE)
        keys = {g.key for g in groups}
        assert "TC-001" in keys
        assert "__no_test_case__" in keys

    def test_duplicate_events_in_chain(self):
        """An event referenced by multiple PIDs should not duplicate in chain."""
        correlator = EventCorrelator()
        evt_a = _make_event(
            event_id="a", source="eventlog", process_id=100,
            parent_process_id=50,
            timestamp_utc="2026-10-20T10:00:00+00:00",
        )
        evt_b = _make_event(
            event_id="b", source="sysmon", process_id=100,
            parent_process_id=50,
            timestamp_utc="2026-10-20T10:00:01+00:00",
        )
        chains = correlator.find_detection_chains([evt_a, evt_b])
        assert len(chains) == 1
        event_ids = [e.event_id for e in chains[0].events]
        assert len(event_ids) == len(set(event_ids))

    def test_sources_present_populated(self):
        """The sources_present set is correctly populated on groups."""
        correlator = EventCorrelator()
        events = [
            _make_event(event_id="a", source="eventlog"),
            _make_event(event_id="b", source="sysmon"),
        ]
        groups = correlator.correlate(events, mode=CorrelationMode.BY_RUN)
        assert groups[0].sources_present == {"eventlog", "sysmon"}
