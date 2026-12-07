"""Unit tests for the NormalizedEvent schema and data model."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from normalisation.schema import NormalizedEvent, VALID_SOURCES


def _make_valid_event(**overrides):
    defaults = {
        "event_id": "evt-001",
        "run_id": "run-20261020-001",
        "test_case_id": "SIM-001",
        "timestamp_utc": "2026-10-20T10:15:30.000+00:00",
        "host_id": "TESTLAB-PC",
        "source": "eventlog",
        "provider": "Microsoft-Windows-PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_code": 4104,
        "process_id": 5432,
        "parent_process_id": 1200,
        "image_name": "powershell.exe",
        "user_context": "TESTLAB\\testuser",
        "severity": "medium",
        "indicator_tags": ["amsi-api-reference"],
        "raw_event_reference": "eventlog://PS/4104/1",
        "collection_status": "collected",
    }
    defaults.update(overrides)
    return NormalizedEvent(**defaults)


class TestRequiredFields:
    def test_all_required_present(self):
        evt = _make_valid_event()
        assert evt.event_id == "evt-001"
        assert evt.timestamp_utc is not None
        assert evt.source is not None
        assert evt.event_code is not None
        assert evt.is_valid

    def test_missing_run_id_fails_validation(self):
        evt = _make_valid_event(run_id="")
        errors = evt.validate()
        assert any("run_id" in e for e in errors)

    def test_missing_timestamp_fails_validation(self):
        evt = _make_valid_event(timestamp_utc="")
        errors = evt.validate()
        assert any("timestamp_utc" in e for e in errors)


class TestOptionalFields:
    def test_optional_fields_can_be_none(self):
        evt = _make_valid_event(
            parent_process_id=None,
            user_context=None,
            raw_event_reference=None,
        )
        assert evt.parent_process_id is None
        assert evt.user_context is None

    def test_indicator_tags_default_empty(self):
        evt = _make_valid_event(indicator_tags=[])
        assert evt.indicator_tags == []


class TestAbsentVsUnknownVsEmpty:
    def test_absent_field_is_none(self):
        evt = _make_valid_event(parent_process_id=None)
        assert evt.parent_process_id is None

    def test_unknown_field_uses_sentinel(self):
        evt = _make_valid_event(user_context="UNKNOWN")
        assert evt.user_context == "UNKNOWN"

    def test_empty_string_preserved(self):
        evt = _make_valid_event(user_context="")
        assert evt.user_context == ""


class TestSerialization:
    def test_to_dict_roundtrip(self):
        evt = _make_valid_event()
        d = evt.to_dict()
        evt2 = NormalizedEvent.from_dict(d)
        assert evt.event_id == evt2.event_id
        assert evt.timestamp_utc == evt2.timestamp_utc
        assert evt.process_id == evt2.process_id

    def test_json_roundtrip(self):
        evt = _make_valid_event()
        json_str = evt.to_json()
        evt2 = NormalizedEvent.from_json(json_str)
        assert evt.event_id == evt2.event_id

    def test_to_dict_includes_all_fields(self):
        evt = _make_valid_event()
        d = evt.to_dict()
        for key in ("event_id", "run_id", "test_case_id", "timestamp_utc",
                     "host_id", "source", "provider", "channel", "event_code",
                     "process_id", "severity", "collection_status"):
            assert key in d


class TestValidation:
    def test_valid_event_passes(self):
        evt = _make_valid_event()
        assert evt.is_valid

    def test_invalid_source_fails(self):
        evt = _make_valid_event(source="NotAValidSource")
        errors = evt.validate()
        assert any("source" in e for e in errors)

    def test_valid_sources(self):
        for src in VALID_SOURCES:
            evt = _make_valid_event(source=src)
            source_errors = [e for e in evt.validate() if "source" in e]
            assert len(source_errors) == 0, f"Source '{src}' should be valid"

    def test_invalid_collection_status(self):
        evt = _make_valid_event(collection_status="bogus")
        errors = evt.validate()
        assert any("collection_status" in e for e in errors)


class TestFromDict:
    def test_unknown_fields_go_to_extra(self):
        data = {
            "event_id": "evt-001",
            "run_id": "run-test",
            "timestamp_utc": "2026-10-20T10:15:30+00:00",
            "host_id": "TESTLAB-PC",
            "source": "eventlog",
            "custom_field": "custom_value",
        }
        evt = NormalizedEvent.from_dict(data)
        assert evt.extra.get("custom_field") == "custom_value"
