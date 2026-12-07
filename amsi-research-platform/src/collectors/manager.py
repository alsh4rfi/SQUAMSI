"""CollectionManager — orchestrates all collectors and aggregates results."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .base import (
    BaseCollector,
    CollectionStatus,
    CollectorResult,
    NormalizedEvent,
)
from .eventlog import EventLogCollector
from .etw import ETWCollector
from .sysmon import SysmonCollector


@dataclass
class CollectionRun:
    """Aggregated result of a multi-collector run."""

    run_id: str
    test_case_id: str
    started_utc: str
    finished_utc: str = ""
    collector_results: list[CollectorResult] = field(default_factory=list)
    total_events: int = 0
    overall_status: CollectionStatus = CollectionStatus.SUCCESS

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "test_case_id": self.test_case_id,
            "started_utc": self.started_utc,
            "finished_utc": self.finished_utc,
            "total_events": self.total_events,
            "overall_status": self.overall_status.value,
            "collectors": [r.to_dict() for r in self.collector_results],
        }


class CollectionManager:
    """Orchestrates multiple telemetry collectors and aggregates results."""

    def __init__(
        self,
        run_id: str = "",
        host_id: str = "",
        enable_eventlog: bool = True,
        enable_etw: bool = True,
        enable_sysmon: bool = True,
        eventlog_channels: list[str] | None = None,
        etw_providers: list[str] | None = None,
        sysmon_event_ids: set[int] | None = None,
        max_events: int = 500,
    ) -> None:
        self.run_id = run_id
        self.host_id = host_id
        self.collectors: list[BaseCollector] = []

        if enable_eventlog:
            self.collectors.append(
                EventLogCollector(
                    channels=eventlog_channels,
                    max_events=max_events,
                    run_id=run_id,
                    host_id=host_id,
                )
            )
        if enable_etw:
            self.collectors.append(
                ETWCollector(providers=etw_providers, run_id=run_id, host_id=host_id)
            )
        if enable_sysmon:
            self.collectors.append(
                SysmonCollector(
                    event_ids=sysmon_event_ids,
                    max_events=max_events,
                    run_id=run_id,
                    host_id=host_id,
                )
            )

        self._last_run: CollectionRun | None = None

    def add_collector(self, collector: BaseCollector) -> None:
        self.collectors.append(collector)

    def collect_all(
        self,
        test_case_id: str = "",
        start_time: str | None = None,
        end_time: str | None = None,
        **kwargs: Any,
    ) -> CollectionRun:
        started = NormalizedEvent.now_utc()
        results: list[CollectorResult] = []
        all_events: list[NormalizedEvent] = []

        for collector in self.collectors:
            try:
                result = collector.collect(
                    test_case_id=test_case_id,
                    start_time=start_time,
                    end_time=end_time,
                    **kwargs,
                )
                results.append(result)
                all_events.extend(result.events)
            except Exception as exc:
                results.append(
                    CollectorResult(
                        collector_name=collector.name,
                        status=CollectionStatus.FAILED,
                        error=str(exc),
                        started_utc=started,
                        finished_utc=NormalizedEvent.now_utc(),
                    )
                )

        finished = NormalizedEvent.now_utc()

        statuses = {r.status for r in results}
        if statuses == {CollectionStatus.SUCCESS}:
            overall = CollectionStatus.SUCCESS
        elif CollectionStatus.SUCCESS in statuses:
            overall = CollectionStatus.PARTIAL
        elif statuses == {CollectionStatus.UNAVAILABLE}:
            overall = CollectionStatus.UNAVAILABLE
        else:
            overall = CollectionStatus.FAILED

        run = CollectionRun(
            run_id=self.run_id,
            test_case_id=test_case_id,
            started_utc=started,
            finished_utc=finished,
            collector_results=results,
            total_events=len(all_events),
            overall_status=overall,
        )
        self._last_run = run
        return run

    def get_all_events(self) -> list[NormalizedEvent]:
        if not self._last_run:
            return []
        events: list[NormalizedEvent] = []
        for result in self._last_run.collector_results:
            events.extend(result.events)
        return events

    def save_events_jsonl(self, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        events = self.get_all_events()
        with open(path, "w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event.to_dict(), default=str) + "\n")
        return path

    def save_run_summary(self, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if self._last_run:
            path.write_text(
                json.dumps(self._last_run.to_dict(), indent=2, default=str),
                encoding="utf-8",
            )
        return path

    def availability_report(self) -> dict[str, dict[str, Any]]:
        report: dict[str, dict[str, Any]] = {}
        for collector in self.collectors:
            available = collector.is_available()
            report[collector.name] = {
                "available": available,
                "channels": collector.supported_channels(),
            }
        return report

    @property
    def last_run(self) -> CollectionRun | None:
        return self._last_run
