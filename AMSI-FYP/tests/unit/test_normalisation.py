"""Unit tests for event normalisation from various Windows sources."""

import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from normalisation.schema import NormalizedEvent
from normalisation.normalizer import EventNormalizer


@pytest.fixture
def normalizer():
    return EventNormalizer()


def _extract_single_events(xml_str):
    """Extract individual Event XML strings from an Events wrapper."""
    root = ET.fromstring(xml_str)
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"
    events_xml = []
    for event_el in root.findall(f"{{{ns}}}Event"):
        events_xml.append(ET.tostring(event_el, encoding="unicode"))
    return events_xml


class TestEventLogXMLNormalisation:
    def test_valid_powershell_4104(self, normalizer, sample_eventlog_xml):
        event_xmls = _extract_single_events(sample_eventlog_xml)
        assert len(event_xmls) == 2

        evt = normalizer.normalize(event_xmls[0], "eventlog", "run-test", "TESTLAB-PC")
        assert evt is not None
        assert evt.event_code == 4104
        assert evt.process_id == 5432
        assert evt.channel == "Microsoft-Windows-PowerShell/Operational"
        assert evt.provider == "Microsoft-Windows-PowerShell"
        assert evt.host_id == "TESTLAB-PC"
        assert "10:15:30" in evt.timestamp_utc

    def test_benign_event_parsed(self, normalizer, sample_eventlog_xml):
        event_xmls = _extract_single_events(sample_eventlog_xml)
        evt = normalizer.normalize(event_xmls[1], "eventlog", "run-test", "TESTLAB-PC")
        assert evt is not None
        assert evt.process_id == 3210
        assert evt.event_code == 4104

    def test_dict_event_normalised(self, normalizer):
        raw = {
            "ProviderName": "Microsoft-Windows-PowerShell",
            "Id": 4104,
            "TimeCreated": "2026-10-20T10:15:30Z",
            "ProcessId": 5432,
            "LogName": "Microsoft-Windows-PowerShell/Operational",
            "MachineName": "TESTLAB-PC",
        }
        evt = normalizer.normalize(raw, "eventlog", "run-test", "TESTLAB-PC")
        assert evt is not None
        assert evt.event_code == 4104
        assert evt.process_id == 5432

    def test_malformed_xml_returns_none(self, normalizer):
        evt = normalizer.normalize("not valid xml at all", "eventlog", "run-test")
        assert evt is None
        assert len(normalizer.failures) > 0

    def test_missing_fields_handled(self, normalizer):
        xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="TestProvider"/>
            <EventID>9999</EventID>
            <TimeCreated SystemTime="2026-10-20T12:00:00Z"/>
            <Execution ProcessID="100"/>
            <Channel>Test/Channel</Channel>
            <Computer>TEST-PC</Computer>
          </System>
        </Event>"""
        evt = normalizer.normalize(xml, "eventlog", "run-test", "TEST-PC")
        assert evt is not None
        assert evt.event_code == 9999
        assert evt.parent_process_id is None


class TestSysmonXMLNormalisation:
    def test_valid_sysmon_events(self, normalizer, sample_sysmon_xml):
        event_xmls = _extract_single_events(sample_sysmon_xml)
        assert len(event_xmls) >= 1

        results = []
        for ex in event_xmls:
            evt = normalizer.normalize(ex, "sysmon", "run-test", "TESTLAB-PC")
            if evt is not None:
                results.append(evt)
        assert len(results) >= 1
        assert results[0].source == "sysmon"

    def test_sysmon_dict_normalised(self, normalizer):
        raw = {
            "EventID": 1,
            "UtcTime": "2026-10-20 09:05:00.000",
            "ProcessId": 4500,
            "ParentProcessId": 2100,
            "Image": "C:\\Windows\\System32\\notepad.exe",
            "User": "TESTLAB\\testuser",
            "Computer": "TESTLAB-PC",
        }
        evt = normalizer.normalize(raw, "sysmon", "run-test", "TESTLAB-PC")
        assert evt is not None
        assert evt.event_code == 1
        assert evt.process_id == 4500
        assert evt.parent_process_id == 2100
        assert evt.source == "sysmon"


class TestDuplicateDetection:
    def test_duplicate_events_detected(self, normalizer):
        raw = {
            "ProviderName": "TestProvider",
            "Id": 4104,
            "TimeCreated": "2026-10-20T10:15:30Z",
            "ProcessId": 5432,
            "LogName": "Test/Channel",
        }
        evt1 = normalizer.normalize(raw, "eventlog", "run-test", "TESTLAB-PC")
        evt2 = normalizer.normalize(raw, "eventlog", "run-test", "TESTLAB-PC")
        assert evt1 is not None and evt2 is not None
        assert evt1.event_code == evt2.event_code
        assert evt1.process_id == evt2.process_id
        assert evt1.event_id != evt2.event_id


class TestSchemaValidation:
    def test_valid_event_passes(self):
        evt = NormalizedEvent(
            event_id="evt-001",
            run_id="run-test",
            timestamp_utc="2026-10-20T10:15:30+00:00",
            host_id="TESTLAB-PC",
            source="eventlog",
            provider="Microsoft-Windows-PowerShell",
            channel="Microsoft-Windows-PowerShell/Operational",
            event_code=4104,
            process_id=5432,
            severity="medium",
            collection_status="collected",
        )
        assert evt.is_valid

    def test_missing_required_field_fails(self):
        evt = NormalizedEvent(
            run_id="",
            timestamp_utc="",
            host_id="",
            source="",
        )
        errors = evt.validate()
        assert len(errors) > 0

    def test_invalid_source_fails(self):
        evt = NormalizedEvent(
            run_id="run-test",
            timestamp_utc="2026-10-20T10:15:30+00:00",
            host_id="TESTLAB-PC",
            source="InvalidSource",
        )
        errors = evt.validate()
        assert any("source" in e for e in errors)
