"""Timeline builder: creates ordered event timelines with gap/overlap analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Optional

from normalisation.schema import NormalizedEvent


@dataclass
class TimelineGap:
    """A gap in the event timeline."""
    after_event_id: str
    before_event_id: str
    gap_seconds: float
    gap_start: str
    gap_end: str


@dataclass
class TimelineOverlap:
    """Two events from different sources with overlapping timestamps."""
    event_a_id: str
    event_b_id: str
    source_a: str
    source_b: str
    overlap_seconds: float


@dataclass
class EventTimeline:
    """An ordered timeline of events for a test case or run."""
    timeline_id: str = ""
    run_id: str = ""
    test_case_id: Optional[str] = None
    events: list[NormalizedEvent] = field(default_factory=list)
    gaps: list[TimelineGap] = field(default_factory=list)
    overlaps: list[TimelineOverlap] = field(default_factory=list)
    total_span_seconds: float = 0.0
    sources_represented: set[str] = field(default_factory=set)

    @property
    def event_count(self) -> int:
        return len(self.events)


@dataclass
class TimelineBuilder:
    """Builds ordered event timelines from normalized events."""

    gap_threshold_seconds: float = 5.0
    overlap_threshold_seconds: float = 0.5

    def build(self, events: list[NormalizedEvent],
              timeline_id: str = "",
              run_id: str = "",
              test_case_id: Optional[str] = None) -> EventTimeline:
        """Build a timeline from a list of normalized events."""
        sorted_events = sorted(events, key=lambda e: e.timestamp_utc or "")

        gaps = self._detect_gaps(sorted_events)
        overlaps = self._detect_overlaps(sorted_events)

        total_span = 0.0
        if len(sorted_events) >= 2:
            first_ts = self._parse_ts(sorted_events[0].timestamp_utc)
            last_ts = self._parse_ts(sorted_events[-1].timestamp_utc)
            if first_ts and last_ts:
                total_span = (last_ts - first_ts).total_seconds()

        sources = {e.source for e in sorted_events}

        return EventTimeline(
            timeline_id=timeline_id or f"tl-{run_id}-{test_case_id or 'all'}",
            run_id=run_id,
            test_case_id=test_case_id,
            events=sorted_events,
            gaps=gaps,
            overlaps=overlaps,
            total_span_seconds=total_span,
            sources_represented=sources,
        )

    def build_per_source(self, events: list[NormalizedEvent],
                         run_id: str = "") -> dict[str, EventTimeline]:
        """Build separate timelines per telemetry source."""
        by_source: dict[str, list[NormalizedEvent]] = {}
        for evt in events:
            by_source.setdefault(evt.source, []).append(evt)

        timelines: dict[str, EventTimeline] = {}
        for source, source_events in by_source.items():
            timelines[source] = self.build(
                source_events,
                timeline_id=f"tl-{run_id}-{source}",
                run_id=run_id,
            )
        return timelines

    def _detect_gaps(self, sorted_events: list[NormalizedEvent]) -> list[TimelineGap]:
        gaps: list[TimelineGap] = []
        for i in range(len(sorted_events) - 1):
            ts_a = self._parse_ts(sorted_events[i].timestamp_utc)
            ts_b = self._parse_ts(sorted_events[i + 1].timestamp_utc)
            if ts_a is None or ts_b is None:
                continue
            delta = (ts_b - ts_a).total_seconds()
            if delta > self.gap_threshold_seconds:
                gaps.append(TimelineGap(
                    after_event_id=sorted_events[i].event_id,
                    before_event_id=sorted_events[i + 1].event_id,
                    gap_seconds=delta,
                    gap_start=sorted_events[i].timestamp_utc,
                    gap_end=sorted_events[i + 1].timestamp_utc,
                ))
        return gaps

    def _detect_overlaps(self, sorted_events: list[NormalizedEvent]) -> list[TimelineOverlap]:
        """Detect temporally overlapping events from different sources."""
        overlaps: list[TimelineOverlap] = []
        for i in range(len(sorted_events)):
            for j in range(i + 1, min(i + 20, len(sorted_events))):
                evt_a = sorted_events[i]
                evt_b = sorted_events[j]
                if evt_a.source == evt_b.source:
                    continue
                ts_a = self._parse_ts(evt_a.timestamp_utc)
                ts_b = self._parse_ts(evt_b.timestamp_utc)
                if ts_a is None or ts_b is None:
                    continue
                delta = abs((ts_b - ts_a).total_seconds())
                if delta <= self.overlap_threshold_seconds:
                    overlaps.append(TimelineOverlap(
                        event_a_id=evt_a.event_id,
                        event_b_id=evt_b.event_id,
                        source_a=evt_a.source,
                        source_b=evt_b.source,
                        overlap_seconds=delta,
                    ))
        return overlaps

    @staticmethod
    def _parse_ts(ts_str: str) -> Optional[datetime]:
        if not ts_str:
            return None
        try:
            dt = datetime.fromisoformat(ts_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, TypeError):
            return None
