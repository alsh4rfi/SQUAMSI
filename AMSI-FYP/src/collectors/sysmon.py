"""Sysmon event collector — reads from the Sysmon operational log."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from .base import (
    BaseCollector,
    CollectionStatus,
    CollectorResult,
    NormalizedEvent,
)


SYSMON_EVENT_IDS: dict[int, str] = {
    1: "ProcessCreate",
    2: "FileCreateTime",
    3: "NetworkConnect",
    5: "ProcessTerminate",
    6: "DriverLoad",
    7: "ImageLoad",
    8: "CreateRemoteThread",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegistryEvent_CreateDelete",
    13: "RegistryEvent_ValueSet",
    15: "FileCreateStreamHash",
    17: "PipeEvent_Created",
    22: "DNSEvent",
    23: "FileDelete",
    25: "ProcessTampering",
    26: "FileDeleteDetected",
}

AMSI_RELEVANT_IDS = {1, 7, 8, 10, 13, 25}

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def _run_ps(command: str, timeout: int = 60) -> str | None:
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


class SysmonCollector(BaseCollector):
    """Collects events from the Sysmon operational log channel."""

    def __init__(
        self,
        event_ids: set[int] | None = None,
        max_events: int = 500,
        run_id: str = "",
        host_id: str = "",
    ) -> None:
        super().__init__(name="sysmon", run_id=run_id, host_id=host_id)
        self.event_ids = event_ids or AMSI_RELEVANT_IDS
        self.max_events = max_events

    def supported_channels(self) -> list[str]:
        return [SYSMON_CHANNEL]

    def is_available(self) -> bool:
        if sys.platform != "win32":
            return False
        check = _run_ps(
            f"try {{ Get-WinEvent -LogName '{SYSMON_CHANNEL}' -MaxEvents 1 "
            f"-ErrorAction Stop | Out-Null; 'OK' }} catch {{ 'FAIL' }}"
        )
        return check == "OK"

    def collect(
        self,
        test_case_id: str = "",
        start_time: str | None = None,
        end_time: str | None = None,
        process_name_filter: str | None = None,
        **kwargs: Any,
    ) -> CollectorResult:
        started = NormalizedEvent.now_utc()

        if not self.is_available():
            return self._make_result(
                CollectionStatus.UNAVAILABLE,
                error="Sysmon channel not available",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        id_list = ",".join(str(i) for i in sorted(self.event_ids))
        filter_parts = [f"LogName='{SYSMON_CHANNEL}'", f"Id={id_list}"]
        if start_time:
            filter_parts.append(f"StartTime='{start_time}'")
        if end_time:
            filter_parts.append(f"EndTime='{end_time}'")

        filter_ht = "; ".join(filter_parts)

        ps_cmd = (
            f"Get-WinEvent -FilterHashtable @{{{filter_ht}}} "
            f"-MaxEvents {self.max_events} -ErrorAction Stop | "
            f"ForEach-Object {{ "
            f"  $xml = [xml]$_.ToXml(); "
            f"  $data = @{{}}; "
            f"  $xml.Event.EventData.Data | ForEach-Object {{ "
            f"    $data[$_.Name] = $_.'#text' "
            f"  }}; "
            f"  [PSCustomObject]@{{ "
            f"    Id = $_.Id; "
            f"    TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); "
            f"    ProviderName = $_.ProviderName; "
            f"    ProcessId = $_.ProcessId; "
            f"    LevelDisplayName = $_.LevelDisplayName; "
            f"    EventData = $data "
            f"  }} "
            f"}} | ConvertTo-Json -Depth 4"
        )

        raw = _run_ps(ps_cmd, timeout=90)
        if not raw:
            return self._make_result(
                CollectionStatus.FAILED,
                error="No events returned from Sysmon channel",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        try:
            records = json.loads(raw)
        except json.JSONDecodeError as exc:
            return self._make_result(
                CollectionStatus.FAILED,
                error=f"JSON parse error: {exc}",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        if isinstance(records, dict):
            records = [records]

        events: list[NormalizedEvent] = []
        for rec in records:
            ed = rec.get("EventData", {}) or {}

            if process_name_filter and process_name_filter.lower() not in (
                ed.get("Image", "") or ""
            ).lower():
                continue

            event_code = rec.get("Id")
            event_label = SYSMON_EVENT_IDS.get(event_code, f"Unknown_{event_code}")
            tags = [f"sysmon:{event_label}"]

            if event_code == 10:
                target = ed.get("TargetImage", "")
                if "amsi" in target.lower():
                    tags.append("amsi:process_access")
            if event_code == 7:
                loaded = ed.get("ImageLoaded", "")
                if "amsi.dll" in loaded.lower():
                    tags.append("amsi:dll_load")
            if event_code == 25:
                tags.append("tamper:process_tampering")

            event = NormalizedEvent(
                run_id=self.run_id,
                test_case_id=test_case_id,
                timestamp_utc=rec.get("TimeCreated", ""),
                host_id=self.host_id,
                source="sysmon",
                provider=rec.get("ProviderName", "Microsoft-Windows-Sysmon"),
                channel=SYSMON_CHANNEL,
                event_code=event_code,
                process_id=_safe_int(ed.get("ProcessId", rec.get("ProcessId"))),
                parent_process_id=_safe_int(ed.get("ParentProcessId")),
                image_name=ed.get("Image", ""),
                user_context=ed.get("User", ""),
                severity=rec.get("LevelDisplayName", ""),
                indicator_tags=tags,
                raw_event_reference=json.dumps(rec, default=str),
                collection_status=CollectionStatus.SUCCESS.value,
            )
            events.append(event)

        return self._make_result(
            CollectionStatus.SUCCESS,
            events=events,
            started=started,
            finished=NormalizedEvent.now_utc(),
            metadata={"event_ids_queried": sorted(self.event_ids)},
        )


def _safe_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None
