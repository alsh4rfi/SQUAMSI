"""Event normalizer: maps raw telemetry from various sources to NormalizedEvent."""

from __future__ import annotations

import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .schema import NormalizedEvent, CollectionStatus, SCHEMA_VERSION
from .timestamp import TimestampNormalizer


@dataclass
class NormalizationFailure:
    raw_event: Any
    source: str
    reason: str
    timestamp: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


@dataclass
class EventNormalizer:
    """Maps raw events from collectors to NormalizedEvent instances."""

    timestamp_normalizer: TimestampNormalizer = field(default_factory=TimestampNormalizer)
    failures: list[NormalizationFailure] = field(default_factory=list)
    _custom_mappers: dict[str, Callable] = field(default_factory=dict)

    def register_mapper(self, source: str, mapper: Callable[[Any, str, str], Optional[NormalizedEvent]]) -> None:
        """Register a custom mapper for a source type."""
        self._custom_mappers[source] = mapper

    def normalize(self, raw_event: Any, source: str, run_id: str,
                  host_id: str = "", test_case_id: Optional[str] = None) -> Optional[NormalizedEvent]:
        """Normalize a single raw event. Returns None and records failure on error."""
        try:
            if source in self._custom_mappers:
                return self._custom_mappers[source](raw_event, run_id, host_id)

            if source == "eventlog":
                return self._map_eventlog(raw_event, run_id, host_id, test_case_id)
            elif source == "etw":
                return self._map_etw(raw_event, run_id, host_id, test_case_id)
            elif source == "sysmon":
                return self._map_sysmon(raw_event, run_id, host_id, test_case_id)
            elif source == "defender":
                return self._map_defender(raw_event, run_id, host_id, test_case_id)
            elif source == "powershell":
                return self._map_powershell(raw_event, run_id, host_id, test_case_id)
            elif source == "synthetic":
                return self._map_synthetic(raw_event, run_id, host_id, test_case_id)
            else:
                return self._map_generic(raw_event, source, run_id, host_id, test_case_id)
        except Exception as exc:
            self.failures.append(NormalizationFailure(
                raw_event=str(raw_event)[:500],
                source=source,
                reason=str(exc),
            ))
            return None

    def normalize_batch(self, raw_events: list[Any], source: str, run_id: str,
                        host_id: str = "", test_case_id: Optional[str] = None) -> list[NormalizedEvent]:
        results = []
        for raw in raw_events:
            evt = self.normalize(raw, source, run_id, host_id, test_case_id)
            if evt is not None:
                results.append(evt)
        return results

    # --- Source-specific mappers -----------------------------------------------

    def _map_eventlog(self, raw: Any, run_id: str, host_id: str,
                      test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        """Map Windows Event Log XML or dict to NormalizedEvent."""
        if isinstance(raw, str):
            return self._map_eventlog_xml(raw, run_id, host_id, test_case_id)
        if isinstance(raw, dict):
            return self._map_eventlog_dict(raw, run_id, host_id, test_case_id)
        self.failures.append(NormalizationFailure(
            raw_event=str(raw)[:500], source="eventlog",
            reason=f"Unsupported raw event type: {type(raw).__name__}",
        ))
        return None

    def _map_eventlog_xml(self, xml_str: str, run_id: str, host_id: str,
                          test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError as exc:
            self.failures.append(NormalizationFailure(
                raw_event=xml_str[:500], source="eventlog",
                reason=f"XML parse error: {exc}",
            ))
            return None

        system = root.find("e:System", ns)
        if system is None:
            system = root.find("System")

        provider_name = ""
        event_code = None
        timestamp_raw = ""
        pid = None
        channel = ""

        if system is not None:
            prov = system.find("e:Provider", ns)
            if prov is None:
                prov = system.find("Provider")
            if prov is not None:
                provider_name = prov.get("Name", "")

            eid = system.find("e:EventID", ns)
            if eid is None:
                eid = system.find("EventID")
            if eid is not None and eid.text:
                try:
                    event_code = int(eid.text)
                except ValueError:
                    pass

            tc = system.find("e:TimeCreated", ns)
            if tc is None:
                tc = system.find("TimeCreated")
            if tc is not None:
                timestamp_raw = tc.get("SystemTime", "")

            exec_el = system.find("e:Execution", ns)
            if exec_el is None:
                exec_el = system.find("Execution")
            if exec_el is not None:
                pid_str = exec_el.get("ProcessID", "")
                if pid_str:
                    try:
                        pid = int(pid_str)
                    except ValueError:
                        pass

            ch = system.find("e:Channel", ns)
            if ch is None:
                ch = system.find("Channel")
            if ch is not None and ch.text:
                channel = ch.text

        ts = self.timestamp_normalizer.normalize(timestamp_raw, host_id) or ""

        return NormalizedEvent(
            run_id=run_id,
            test_case_id=test_case_id,
            timestamp_utc=ts,
            host_id=host_id or "unknown",
            source="eventlog",
            provider=provider_name,
            channel=channel,
            event_code=event_code,
            process_id=pid,
            collection_status=CollectionStatus.COLLECTED.value,
            raw_event_reference=None,
        )

    def _map_eventlog_dict(self, raw: dict, run_id: str, host_id: str,
                           test_case_id: Optional[str]) -> NormalizedEvent:
        ts_raw = raw.get("TimeCreated", raw.get("timestamp", ""))
        ts = self.timestamp_normalizer.normalize(str(ts_raw), host_id) or ""

        event_code = None
        eid_raw = raw.get("Id", raw.get("EventID", raw.get("event_id")))
        if eid_raw is not None:
            try:
                event_code = int(eid_raw)
            except (ValueError, TypeError):
                pass

        pid = None
        pid_raw = raw.get("ProcessId", raw.get("process_id"))
        if pid_raw is not None:
            try:
                pid = int(pid_raw)
            except (ValueError, TypeError):
                pass

        return NormalizedEvent(
            run_id=run_id,
            test_case_id=test_case_id,
            timestamp_utc=ts,
            host_id=host_id or raw.get("MachineName", "unknown"),
            source="eventlog",
            provider=raw.get("ProviderName", raw.get("provider", "")),
            channel=raw.get("LogName", raw.get("channel", "")),
            event_code=event_code,
            process_id=pid,
            user_context=raw.get("UserId", raw.get("user", None)),
            severity=_map_level(raw.get("Level", raw.get("LevelDisplayName"))),
            collection_status=CollectionStatus.COLLECTED.value,
        )

    def _map_etw(self, raw: Any, run_id: str, host_id: str,
                 test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        if not isinstance(raw, dict):
            self.failures.append(NormalizationFailure(
                raw_event=str(raw)[:500], source="etw",
                reason=f"Expected dict, got {type(raw).__name__}",
            ))
            return None

        ts_raw = raw.get("Timestamp", raw.get("TimeStamp", ""))
        ts = self.timestamp_normalizer.normalize(str(ts_raw), host_id) or ""

        event_code = None
        eid_raw = raw.get("Id", raw.get("EventId", raw.get("Opcode")))
        if eid_raw is not None:
            try:
                event_code = int(eid_raw)
            except (ValueError, TypeError):
                pass

        pid = None
        pid_raw = raw.get("ProcessId", raw.get("ProcessID"))
        if pid_raw is not None:
            try:
                pid = int(pid_raw)
            except (ValueError, TypeError):
                pass

        return NormalizedEvent(
            run_id=run_id,
            test_case_id=test_case_id,
            timestamp_utc=ts,
            host_id=host_id or "unknown",
            source="etw",
            provider=raw.get("ProviderName", raw.get("Provider", "")),
            channel=raw.get("Channel", "etw-trace"),
            event_code=event_code,
            process_id=pid,
            severity=_map_level(raw.get("Level")),
            collection_status=CollectionStatus.COLLECTED.value,
            extra={k: v for k, v in raw.items()
                   if k not in {"Timestamp", "TimeStamp", "Id", "EventId", "Opcode",
                                "ProcessId", "ProcessID", "ProviderName", "Provider",
                                "Channel", "Level"}},
        )

    def _map_sysmon(self, raw: Any, run_id: str, host_id: str,
                    test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        """Map Sysmon event (XML or dict). Sysmon events are Event Log events
        from 'Microsoft-Windows-Sysmon/Operational' but have richer EventData."""
        if isinstance(raw, str):
            evt = self._map_eventlog_xml(raw, run_id, host_id, test_case_id)
            if evt:
                evt.source = "sysmon"
                evt.provider = "Microsoft-Windows-Sysmon"
                self._enrich_sysmon_from_xml(raw, evt)
            return evt

        if isinstance(raw, dict):
            ts_raw = raw.get("UtcTime", raw.get("TimeCreated", ""))
            ts = self.timestamp_normalizer.normalize(str(ts_raw), host_id) or ""

            event_code = None
            eid_raw = raw.get("EventID", raw.get("EventId"))
            if eid_raw is not None:
                try:
                    event_code = int(eid_raw)
                except (ValueError, TypeError):
                    pass

            pid = None
            pid_raw = raw.get("ProcessId", raw.get("SourceProcessId"))
            if pid_raw is not None:
                try:
                    pid = int(pid_raw)
                except (ValueError, TypeError):
                    pass

            ppid = None
            ppid_raw = raw.get("ParentProcessId")
            if ppid_raw is not None:
                try:
                    ppid = int(ppid_raw)
                except (ValueError, TypeError):
                    pass

            return NormalizedEvent(
                run_id=run_id,
                test_case_id=test_case_id,
                timestamp_utc=ts,
                host_id=host_id or raw.get("Computer", "unknown"),
                source="sysmon",
                provider="Microsoft-Windows-Sysmon",
                channel="Microsoft-Windows-Sysmon/Operational",
                event_code=event_code,
                process_id=pid,
                parent_process_id=ppid,
                image_name=raw.get("Image", raw.get("SourceImage", None)),
                user_context=raw.get("User", None),
                collection_status=CollectionStatus.COLLECTED.value,
                extra={k: v for k, v in raw.items()
                       if k not in {"UtcTime", "TimeCreated", "EventID", "EventId",
                                    "ProcessId", "SourceProcessId", "ParentProcessId",
                                    "Computer", "Image", "SourceImage", "User"}},
            )

        self.failures.append(NormalizationFailure(
            raw_event=str(raw)[:500], source="sysmon",
            reason=f"Unsupported type: {type(raw).__name__}",
        ))
        return None

    def _enrich_sysmon_from_xml(self, xml_str: str, evt: NormalizedEvent) -> None:
        """Pull Sysmon-specific EventData fields from XML."""
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return
        event_data = root.find("e:EventData", ns)
        if event_data is None:
            event_data = root.find("EventData")
        if event_data is None:
            return
        for data_el in event_data:
            name = data_el.get("Name", "")
            val = data_el.text or ""
            if name == "Image":
                evt.image_name = val
            elif name == "ParentProcessId":
                try:
                    evt.parent_process_id = int(val)
                except ValueError:
                    pass
            elif name == "User":
                evt.user_context = val
            elif name:
                evt.extra[name] = val

    def _map_defender(self, raw: Any, run_id: str, host_id: str,
                      test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        if isinstance(raw, str):
            evt = self._map_eventlog_xml(raw, run_id, host_id, test_case_id)
            if evt:
                evt.source = "defender"
            return evt
        if isinstance(raw, dict):
            evt = self._map_eventlog_dict(raw, run_id, host_id, test_case_id)
            evt.source = "defender"
            return evt
        return None

    def _map_powershell(self, raw: Any, run_id: str, host_id: str,
                        test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        if isinstance(raw, dict):
            evt = self._map_eventlog_dict(raw, run_id, host_id, test_case_id)
            evt.source = "powershell"
            if not evt.channel:
                evt.channel = "Microsoft-Windows-PowerShell/Operational"
            return evt
        if isinstance(raw, str):
            evt = self._map_eventlog_xml(raw, run_id, host_id, test_case_id)
            if evt:
                evt.source = "powershell"
            return evt
        return None

    def _map_synthetic(self, raw: Any, run_id: str, host_id: str,
                       test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        if isinstance(raw, dict):
            return NormalizedEvent.from_dict({
                **raw,
                "run_id": run_id,
                "test_case_id": test_case_id,
                "host_id": host_id or raw.get("host_id", "synthetic-host"),
                "source": "synthetic",
                "is_synthetic": True,
                "collection_status": CollectionStatus.COLLECTED.value,
            })
        return None

    def _map_generic(self, raw: Any, source: str, run_id: str, host_id: str,
                     test_case_id: Optional[str]) -> Optional[NormalizedEvent]:
        if isinstance(raw, dict):
            ts_raw = raw.get("timestamp", raw.get("Timestamp", raw.get("TimeCreated", "")))
            ts = self.timestamp_normalizer.normalize(str(ts_raw), host_id) or ""
            return NormalizedEvent(
                run_id=run_id,
                test_case_id=test_case_id,
                timestamp_utc=ts,
                host_id=host_id or "unknown",
                source=source if source in {"eventlog", "etw", "sysmon", "defender",
                                            "powershell", "synthetic", "manual"} else "manual",
                provider=raw.get("provider", raw.get("ProviderName", "")),
                channel=raw.get("channel", raw.get("Channel", "")),
                collection_status=CollectionStatus.COLLECTED.value,
                extra=raw,
            )
        return None


def _map_level(level: Any) -> Optional[str]:
    """Map Windows event level to normalized severity."""
    if level is None:
        return None
    level_map = {
        0: "informational",  # LogAlways
        1: "critical",
        2: "high",           # Error
        3: "medium",         # Warning
        4: "informational",  # Information
        5: "low",            # Verbose
        "LogAlways": "informational",
        "Critical": "critical",
        "Error": "high",
        "Warning": "medium",
        "Information": "informational",
        "Verbose": "low",
    }
    mapped = level_map.get(level)
    if mapped:
        return mapped
    try:
        return level_map.get(int(level))
    except (ValueError, TypeError):
        return None
