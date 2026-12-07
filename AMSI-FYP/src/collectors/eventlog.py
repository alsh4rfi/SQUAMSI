"""Windows Event Log collector using PowerShell / wevtutil subprocess calls."""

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


CHANNELS = {
    "security": "Security",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
}

PS_LOGGING_EVENT_IDS = {
    4104: "ScriptBlockLogging",
    4103: "ModuleLogging",
}

DEFENDER_EVENT_IDS = {
    1116: "Detection",
    1117: "Action",
    5001: "RealTimeProtectionDisabled",
    5007: "ConfigChanged",
}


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


class EventLogCollector(BaseCollector):
    """Collects events from Windows Event Log channels."""

    def __init__(
        self,
        channels: list[str] | None = None,
        max_events: int = 500,
        run_id: str = "",
        host_id: str = "",
    ) -> None:
        super().__init__(name="eventlog", run_id=run_id, host_id=host_id)
        self.channels = channels or list(CHANNELS.values())
        self.max_events = max_events

    def supported_channels(self) -> list[str]:
        return list(self.channels)

    def is_available(self) -> bool:
        return sys.platform == "win32"

    def collect(
        self,
        test_case_id: str = "",
        start_time: str | None = None,
        end_time: str | None = None,
        **kwargs: Any,
    ) -> CollectorResult:
        started = NormalizedEvent.now_utc()

        if not self.is_available():
            return self._make_result(
                CollectionStatus.UNAVAILABLE,
                error="Not running on Windows",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        all_events: list[NormalizedEvent] = []
        errors: list[str] = []

        for channel in self.channels:
            try:
                events = self._collect_channel(
                    channel, test_case_id, start_time, end_time
                )
                all_events.extend(events)
            except Exception as exc:
                errors.append(f"{channel}: {exc}")

        status = CollectionStatus.SUCCESS
        if errors and all_events:
            status = CollectionStatus.PARTIAL
        elif errors and not all_events:
            status = CollectionStatus.FAILED

        return self._make_result(
            status,
            events=all_events,
            error="; ".join(errors) if errors else None,
            started=started,
            finished=NormalizedEvent.now_utc(),
            metadata={
                "channels_attempted": self.channels,
                "max_events_per_channel": self.max_events,
            },
        )

    def _collect_channel(
        self,
        channel: str,
        test_case_id: str,
        start_time: str | None,
        end_time: str | None,
    ) -> list[NormalizedEvent]:
        time_filter = ""
        if start_time:
            time_filter = (
                f" -FilterHashtable @{{LogName='{channel}'; "
                f"StartTime='{start_time}'"
            )
            if end_time:
                time_filter += f"; EndTime='{end_time}'"
            time_filter += "}"
        else:
            time_filter = f" -LogName '{channel}'"

        ps_cmd = (
            f"Get-WinEvent{time_filter} -MaxEvents {self.max_events} "
            f"-ErrorAction Stop | "
            f"Select-Object Id, TimeCreated, ProviderName, LevelDisplayName, "
            f"ProcessId, Message, MachineName | "
            f"ConvertTo-Json -Depth 3"
        )

        raw = _run_ps(ps_cmd, timeout=60)
        if not raw:
            return []

        try:
            records = json.loads(raw)
        except json.JSONDecodeError:
            return []

        if isinstance(records, dict):
            records = [records]

        events: list[NormalizedEvent] = []
        for rec in records:
            ts_raw = rec.get("TimeCreated", "")
            if isinstance(ts_raw, str) and "/Date(" in ts_raw:
                import re
                m = re.search(r"/Date\((\d+)\)/", ts_raw)
                if m:
                    from datetime import datetime, timezone
                    epoch_ms = int(m.group(1))
                    ts_raw = datetime.fromtimestamp(
                        epoch_ms / 1000, tz=timezone.utc
                    ).isoformat()

            event = NormalizedEvent(
                run_id=self.run_id,
                test_case_id=test_case_id,
                timestamp_utc=ts_raw,
                host_id=self.host_id or rec.get("MachineName", ""),
                source="eventlog",
                provider=rec.get("ProviderName", ""),
                channel=channel,
                event_code=rec.get("Id"),
                process_id=rec.get("ProcessId"),
                severity=rec.get("LevelDisplayName", ""),
                raw_event_reference=json.dumps(rec, default=str),
                collection_status=CollectionStatus.SUCCESS.value,
            )

            msg = rec.get("Message", "") or ""
            self._tag_event(event, msg)
            events.append(event)

        return events

    @staticmethod
    def _tag_event(event: NormalizedEvent, message: str) -> None:
        tags: list[str] = []
        lower_msg = message.lower()

        suspicious_keywords = [
            "virtualprotect",
            "getprocaddress",
            "amsiscanbuffer",
            "amsiutils",
            "amsiinitfailed",
            "loadlibrary",
            "marshal",
            "ntprotectvirtualmemory",
        ]
        for kw in suspicious_keywords:
            if kw in lower_msg:
                tags.append(f"keyword:{kw}")

        if event.event_code in PS_LOGGING_EVENT_IDS:
            tags.append(f"ps_logging:{PS_LOGGING_EVENT_IDS[event.event_code]}")
        if event.event_code in DEFENDER_EVENT_IDS:
            tags.append(f"defender:{DEFENDER_EVENT_IDS[event.event_code]}")

        event.indicator_tags = tags
