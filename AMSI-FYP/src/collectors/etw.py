"""ETW trace collector — reads from live trace sessions or exported ETL files."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .base import (
    BaseCollector,
    CollectionStatus,
    CollectorResult,
    NormalizedEvent,
)


TARGET_PROVIDERS = {
    "Microsoft-Antimalware-Scan-Interface": "{2A576B87-09A7-520E-C21A-4942F0271D67}",
    "Microsoft-Windows-Kernel-Audit-API-Calls": "{E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}",
}


def _run_cmd(args: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return -1, "", str(exc)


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


class ETWCollector(BaseCollector):
    """Collects events from ETW trace sessions or ETL file exports."""

    def __init__(
        self,
        providers: list[str] | None = None,
        run_id: str = "",
        host_id: str = "",
    ) -> None:
        super().__init__(name="etw", run_id=run_id, host_id=host_id)
        self.providers = providers or list(TARGET_PROVIDERS.keys())

    def supported_channels(self) -> list[str]:
        return list(self.providers)

    def is_available(self) -> bool:
        if sys.platform != "win32":
            return False
        rc, _, _ = _run_cmd(["logman", "query", "providers"])
        return rc == 0

    def collect(
        self,
        test_case_id: str = "",
        start_time: str | None = None,
        end_time: str | None = None,
        etl_path: str | None = None,
        **kwargs: Any,
    ) -> CollectorResult:
        started = NormalizedEvent.now_utc()

        if not self.is_available():
            return self._make_result(
                CollectionStatus.UNAVAILABLE,
                error="ETW tools not available (not Windows or logman missing)",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        if etl_path:
            return self._collect_from_etl(etl_path, test_case_id, started)

        return self._collect_live_query(test_case_id, started)

    def _collect_live_query(
        self, test_case_id: str, started: str
    ) -> CollectorResult:
        """Query active ETW sessions for provider registration status."""
        all_events: list[NormalizedEvent] = []
        errors: list[str] = []
        provider_status: dict[str, bool] = {}

        for prov in self.providers:
            rc, stdout, stderr = _run_cmd(["logman", "query", "providers", prov])
            registered = rc == 0 and "Provider" in stdout

            provider_status[prov] = registered
            event = NormalizedEvent(
                run_id=self.run_id,
                test_case_id=test_case_id,
                timestamp_utc=NormalizedEvent.now_utc(),
                host_id=self.host_id,
                source="etw",
                provider=prov,
                channel="etw_provider_query",
                severity="informational",
                indicator_tags=["etw:provider_status"],
                collection_status=(
                    CollectionStatus.SUCCESS.value
                    if registered
                    else CollectionStatus.UNAVAILABLE.value
                ),
                extra={"registered": registered, "guid": TARGET_PROVIDERS.get(prov, "")},
            )
            all_events.append(event)

            if not registered:
                errors.append(f"Provider {prov} not registered or inaccessible")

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
            metadata={"provider_status": provider_status},
        )

    def _collect_from_etl(
        self, etl_path: str, test_case_id: str, started: str
    ) -> CollectorResult:
        """Parse an exported ETL file using tracerpt and extract events."""
        etl = Path(etl_path)
        if not etl.exists():
            return self._make_result(
                CollectionStatus.FAILED,
                error=f"ETL file not found: {etl_path}",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_out = Path(tmpdir) / "events.csv"
            rc, stdout, stderr = _run_cmd(
                ["tracerpt", str(etl), "-o", str(csv_out), "-of", "CSV", "-y"],
                timeout=120,
            )

            if rc != 0:
                xml_out = Path(tmpdir) / "events.xml"
                rc, stdout, stderr = _run_cmd(
                    ["tracerpt", str(etl), "-o", str(xml_out), "-of", "XML", "-y"],
                    timeout=120,
                )
                if rc != 0:
                    return self._make_result(
                        CollectionStatus.FAILED,
                        error=f"tracerpt failed: {stderr}",
                        started=started,
                        finished=NormalizedEvent.now_utc(),
                    )
                return self._parse_xml_events(xml_out, test_case_id, started)

            return self._parse_csv_events(csv_out, test_case_id, started)

    def _parse_csv_events(
        self, csv_path: Path, test_case_id: str, started: str
    ) -> CollectorResult:
        import csv

        events: list[NormalizedEvent] = []
        try:
            with open(csv_path, encoding="utf-8", errors="replace") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    event = NormalizedEvent(
                        run_id=self.run_id,
                        test_case_id=test_case_id,
                        timestamp_utc=row.get("TimeStamp", ""),
                        host_id=self.host_id,
                        source="etw",
                        provider=row.get("ProviderName", row.get("Provider Name", "")),
                        channel="etl_import",
                        event_code=_safe_int(row.get("EventID", row.get("Event ID"))),
                        process_id=_safe_int(row.get("ProcessID", row.get("Process ID"))),
                        severity=row.get("Level", ""),
                        raw_event_reference=json.dumps(row, default=str),
                        collection_status=CollectionStatus.SUCCESS.value,
                    )
                    events.append(event)
        except Exception as exc:
            return self._make_result(
                CollectionStatus.FAILED,
                error=f"CSV parse error: {exc}",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        return self._make_result(
            CollectionStatus.SUCCESS,
            events=events,
            started=started,
            finished=NormalizedEvent.now_utc(),
            metadata={"source_file": str(csv_path)},
        )

    def _parse_xml_events(
        self, xml_path: Path, test_case_id: str, started: str
    ) -> CollectorResult:
        import xml.etree.ElementTree as ET

        events: list[NormalizedEvent] = []
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            for ev_elem in root.iter("Event"):
                ts = ""
                provider = ""
                event_id = None
                pid = None

                sys_elem = ev_elem.find("System")
                if sys_elem is not None:
                    tc = sys_elem.find("TimeCreated")
                    if tc is not None:
                        ts = tc.get("SystemTime", "")
                    prov_elem = sys_elem.find("Provider")
                    if prov_elem is not None:
                        provider = prov_elem.get("Name", "")
                    eid = sys_elem.find("EventID")
                    if eid is not None and eid.text:
                        event_id = _safe_int(eid.text)
                    exec_elem = sys_elem.find("Execution")
                    if exec_elem is not None:
                        pid = _safe_int(exec_elem.get("ProcessID"))

                event = NormalizedEvent(
                    run_id=self.run_id,
                    test_case_id=test_case_id,
                    timestamp_utc=ts,
                    host_id=self.host_id,
                    source="etw",
                    provider=provider,
                    channel="etl_import",
                    event_code=event_id,
                    process_id=pid,
                    raw_event_reference=ET.tostring(ev_elem, encoding="unicode"),
                    collection_status=CollectionStatus.SUCCESS.value,
                )
                events.append(event)
        except Exception as exc:
            return self._make_result(
                CollectionStatus.FAILED,
                error=f"XML parse error: {exc}",
                started=started,
                finished=NormalizedEvent.now_utc(),
            )

        return self._make_result(
            CollectionStatus.SUCCESS,
            events=events,
            started=started,
            finished=NormalizedEvent.now_utc(),
            metadata={"source_file": str(xml_path)},
        )


def _safe_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None
