"""Base classes for telemetry collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

try:
    from normalisation.schema import NormalizedEvent
except ImportError:
    from ..normalisation.schema import NormalizedEvent


class CollectionStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"


@dataclass
class CollectorResult:
    """Result of a collection run from a single collector."""

    collector_name: str
    status: CollectionStatus
    events: list[NormalizedEvent] = field(default_factory=list)
    event_count: int = 0
    error: str | None = None
    started_utc: str = ""
    finished_utc: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "collector_name": self.collector_name,
            "status": self.status.value,
            "event_count": self.event_count,
            "error": self.error,
            "started_utc": self.started_utc,
            "finished_utc": self.finished_utc,
            "metadata": self.metadata,
        }


class BaseCollector(ABC):
    """Abstract base for all telemetry collectors."""

    def __init__(self, name: str, run_id: str = "", host_id: str = "") -> None:
        self.name = name
        self.run_id = run_id
        self.host_id = host_id
        self._last_result: CollectorResult | None = None

    @abstractmethod
    def collect(
        self,
        test_case_id: str = "",
        start_time: str | None = None,
        end_time: str | None = None,
        **kwargs: Any,
    ) -> CollectorResult:
        """Collect events for the given time window and test case."""
        ...

    @abstractmethod
    def supported_channels(self) -> list[str]:
        """Return the list of log channels / providers this collector reads."""
        ...

    def is_available(self) -> bool:
        """Check whether this collector can operate on the current system."""
        return True

    def status(self) -> CollectorResult | None:
        return self._last_result

    def _make_result(
        self,
        status: CollectionStatus,
        events: list[NormalizedEvent] | None = None,
        error: str | None = None,
        started: str = "",
        finished: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> CollectorResult:
        evts = events or []
        result = CollectorResult(
            collector_name=self.name,
            status=status,
            events=evts,
            event_count=len(evts),
            error=error,
            started_utc=started,
            finished_utc=finished,
            metadata=metadata or {},
        )
        self._last_result = result
        return result
