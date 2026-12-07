"""Correlation engine: groups and links normalized events."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from normalisation.schema import NormalizedEvent


@dataclass
class CorrelatedEventGroup:
    """A group of events linked by run, test case, process, or time proximity."""
    group_id: str = ""
    run_id: str = ""
    test_case_id: Optional[str] = None
    events: list[NormalizedEvent] = field(default_factory=list)
    process_chain: list[int] = field(default_factory=list)
    time_span_seconds: float = 0.0
    sources_present: set[str] = field(default_factory=set)
    sources_missing: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)

    @property
    def event_count(self) -> int:
        return len(self.events)

    def earliest(self) -> Optional[str]:
        timestamps = [e.timestamp_utc for e in self.events if e.timestamp_utc]
        return min(timestamps) if timestamps else None

    def latest(self) -> Optional[str]:
        timestamps = [e.timestamp_utc for e in self.events if e.timestamp_utc]
        return max(timestamps) if timestamps else None


@dataclass
class PIDReuseWarning:
    pid: int
    first_image: Optional[str]
    second_image: Optional[str]
    time_gap_seconds: float


@dataclass
class CorrelationEngine:
    """Groups and correlates normalized events by run, test case, process, and time."""

    timestamp_tolerance_seconds: float = 2.0
    pid_reuse_threshold_seconds: float = 1.0
    expected_sources: set[str] = field(default_factory=lambda: {
        "scriptblock_4104", "module_4103", "security_4688", "sysmon", "defender",
    })
    pid_reuse_warnings: list[PIDReuseWarning] = field(default_factory=list)

    def correlate_by_run(self, events: list[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
        groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            groups[evt.run_id].append(evt)
        return dict(groups)

    def correlate_by_test_case(self, events: list[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
        groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            key = evt.test_case_id or "__no_test_case__"
            groups[key].append(evt)
        return dict(groups)

    def build_groups(self, events: list[NormalizedEvent]) -> list[CorrelatedEventGroup]:
        """Build correlated groups from events, grouped by (run_id, test_case_id)."""
        key_groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            key = (evt.run_id, evt.test_case_id or "")
            key_groups[key].append(evt)

        results = []
        for (run_id, tc_id), group_events in key_groups.items():
            sorted_events = sorted(group_events, key=lambda e: e.timestamp_utc or "")
            sources_present = {e.source for e in sorted_events}
            sources_missing = self.expected_sources - sources_present

            warnings = []
            if sources_missing:
                warnings.append(
                    f"Missing telemetry sources: {', '.join(sorted(sources_missing))}"
                )

            pid_warnings = self._detect_pid_reuse(sorted_events)
            for pw in pid_warnings:
                warnings.append(
                    f"Possible PID reuse: PID {pw.pid} "
                    f"({pw.first_image} -> {pw.second_image}, "
                    f"gap {pw.time_gap_seconds:.1f}s)"
                )

            time_span = 0.0
            earliest = self._parse_ts(sorted_events[0].timestamp_utc) if sorted_events else None
            latest = self._parse_ts(sorted_events[-1].timestamp_utc) if sorted_events else None
            if earliest and latest:
                time_span = (latest - earliest).total_seconds()

            process_chain = self._build_process_chain(sorted_events)

            grp = CorrelatedEventGroup(
                group_id=f"{run_id}:{tc_id}" if tc_id else run_id,
                run_id=run_id,
                test_case_id=tc_id or None,
                events=sorted_events,
                process_chain=process_chain,
                time_span_seconds=time_span,
                sources_present=sources_present,
                sources_missing=sources_missing,
                warnings=warnings,
            )
            results.append(grp)
        return results

    def find_temporally_close(self, events: list[NormalizedEvent],
                              anchor: NormalizedEvent) -> list[NormalizedEvent]:
        """Find events within the timestamp tolerance of an anchor event."""
        anchor_ts = self._parse_ts(anchor.timestamp_utc)
        if anchor_ts is None:
            return []
        tolerance = timedelta(seconds=self.timestamp_tolerance_seconds)
        close: list[NormalizedEvent] = []
        for evt in events:
            if evt.event_id == anchor.event_id:
                continue
            evt_ts = self._parse_ts(evt.timestamp_utc)
            if evt_ts is not None and abs(evt_ts - anchor_ts) <= tolerance:
                close.append(evt)
        return close

    def _detect_pid_reuse(self, sorted_events: list[NormalizedEvent]) -> list[PIDReuseWarning]:
        """Detect possible PID reuse: same PID, different image, within time threshold."""
        pid_last_seen: dict[int, tuple[str, Optional[str]]] = {}
        warnings: list[PIDReuseWarning] = []

        for evt in sorted_events:
            if evt.process_id is None:
                continue
            pid = evt.process_id
            if pid in pid_last_seen:
                prev_ts_str, prev_image = pid_last_seen[pid]
                if evt.image_name and prev_image and evt.image_name != prev_image:
                    prev_ts = self._parse_ts(prev_ts_str)
                    curr_ts = self._parse_ts(evt.timestamp_utc)
                    gap = 0.0
                    if prev_ts and curr_ts:
                        gap = (curr_ts - prev_ts).total_seconds()
                    w = PIDReuseWarning(
                        pid=pid,
                        first_image=prev_image,
                        second_image=evt.image_name,
                        time_gap_seconds=gap,
                    )
                    warnings.append(w)
                    self.pid_reuse_warnings.append(w)

            pid_last_seen[pid] = (evt.timestamp_utc, evt.image_name)
        return warnings

    def _build_process_chain(self, events: list[NormalizedEvent]) -> list[int]:
        """Build an ordered list of unique PIDs forming parent->child chains."""
        parent_map: dict[int, int] = {}
        all_pids: set[int] = set()

        for evt in events:
            if evt.process_id is not None:
                all_pids.add(evt.process_id)
                if evt.parent_process_id is not None:
                    parent_map[evt.process_id] = evt.parent_process_id

        roots = all_pids - set(parent_map.values())
        if not roots:
            roots = all_pids

        chain: list[int] = []
        visited: set[int] = set()

        def _walk(pid: int) -> None:
            if pid in visited:
                return
            visited.add(pid)
            chain.append(pid)
            for child, parent in parent_map.items():
                if parent == pid:
                    _walk(child)

        for root in sorted(roots):
            _walk(root)

        for pid in sorted(all_pids - visited):
            chain.append(pid)

        return chain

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
