"""Enhanced event correlator with multiple correlation modes and analysis.

Provides flexible event grouping (by run, test case, or temporal window),
cross-sensor detection tracking, detection chain analysis, and Jaccard
similarity for pairwise sensor overlap.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

try:
    from normalisation.schema import NormalizedEvent
except ImportError:
    from ..normalisation.schema import NormalizedEvent


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class CorrelationMode(Enum):
    """Supported event correlation strategies."""
    BY_RUN = "by_run"
    BY_TEST_CASE = "by_test_case"
    TEMPORAL = "temporal"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class CorrelatedGroup:
    """A group of events linked by a correlation strategy."""
    group_id: str = ""
    mode: str = ""
    key: str = ""
    events: list[NormalizedEvent] = field(default_factory=list)
    time_span_seconds: float = 0.0
    sources_present: set[str] = field(default_factory=set)
    process_ids: set[int] = field(default_factory=set)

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
class DetectionChain:
    """An ordered sequence of related events across different sensors."""
    chain_id: str = ""
    events: list[NormalizedEvent] = field(default_factory=list)
    sensors_involved: list[str] = field(default_factory=list)
    time_span_seconds: float = 0.0
    process_ids: set[int] = field(default_factory=set)


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

class EventCorrelator:
    """Enhanced event correlator supporting multiple grouping strategies."""

    def __init__(self, expected_sources: Optional[set[str]] = None) -> None:
        self.expected_sources: set[str] = expected_sources or {
            "eventlog", "powershell", "defender", "sysmon", "etw",
        }

    # ------------------------------------------------------------------
    # Core correlation dispatch
    # ------------------------------------------------------------------

    def correlate(
        self,
        events: list[NormalizedEvent],
        mode: CorrelationMode = CorrelationMode.TEMPORAL,
        window_seconds: float = 5.0,
    ) -> list[CorrelatedGroup]:
        """Group *events* according to the chosen correlation *mode*.

        Parameters
        ----------
        events:
            Flat list of normalized events to correlate.
        mode:
            The grouping strategy (see :class:`CorrelationMode`).
        window_seconds:
            Time window in seconds (only used by ``TEMPORAL`` mode).

        Returns
        -------
        list[CorrelatedGroup]
            One :class:`CorrelatedGroup` per cluster of related events.
        """
        if mode is CorrelationMode.BY_RUN:
            return self._correlate_by_run(events)
        if mode is CorrelationMode.BY_TEST_CASE:
            return self._correlate_by_test_case(events)
        if mode is CorrelationMode.TEMPORAL:
            return self._correlate_temporal(events, window_seconds)
        raise ValueError(f"Unknown correlation mode: {mode!r}")

    # ------------------------------------------------------------------
    # Mode implementations
    # ------------------------------------------------------------------

    def _correlate_by_run(
        self, events: list[NormalizedEvent]
    ) -> list[CorrelatedGroup]:
        """Group all events that share the same ``run_id``."""
        buckets: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            buckets[evt.run_id].append(evt)
        return [
            self._make_group(key, grp, CorrelationMode.BY_RUN)
            for key, grp in buckets.items()
        ]

    def _correlate_by_test_case(
        self, events: list[NormalizedEvent]
    ) -> list[CorrelatedGroup]:
        """Group events by ``test_case_id`` (falls back to metadata)."""
        buckets: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            tc_id = self._resolve_test_case_id(evt)
            buckets[tc_id].append(evt)
        return [
            self._make_group(key, grp, CorrelationMode.BY_TEST_CASE)
            for key, grp in buckets.items()
        ]

    def _correlate_temporal(
        self, events: list[NormalizedEvent], window_seconds: float
    ) -> list[CorrelatedGroup]:
        """Group events within *window_seconds* of each other (transitive).

        Uses a simple sweep: sort by timestamp, then extend the current
        cluster as long as consecutive events are within the window of the
        cluster's latest timestamp.
        """
        if not events:
            return []

        sorted_events = sorted(events, key=lambda e: e.timestamp_utc or "")
        clusters: list[list[NormalizedEvent]] = []
        current_cluster: list[NormalizedEvent] = [sorted_events[0]]
        cluster_latest = self._parse_ts(sorted_events[0].timestamp_utc)

        for evt in sorted_events[1:]:
            evt_ts = self._parse_ts(evt.timestamp_utc)
            if (
                cluster_latest is not None
                and evt_ts is not None
                and (evt_ts - cluster_latest).total_seconds() <= window_seconds
            ):
                current_cluster.append(evt)
                if evt_ts > cluster_latest:
                    cluster_latest = evt_ts
            else:
                clusters.append(current_cluster)
                current_cluster = [evt]
                cluster_latest = evt_ts

        clusters.append(current_cluster)

        return [
            self._make_group(
                f"temporal-{idx}",
                cluster,
                CorrelationMode.TEMPORAL,
            )
            for idx, cluster in enumerate(clusters)
        ]

    # ------------------------------------------------------------------
    # Cross-sensor detection tracking
    # ------------------------------------------------------------------

    def cross_sensor_summary(
        self, groups: list[CorrelatedGroup]
    ) -> dict[str, dict[str, bool]]:
        """For each test case, show which sensors fired and which missed.

        Parameters
        ----------
        groups:
            Correlated groups (typically produced by :meth:`correlate` with
            ``BY_TEST_CASE`` mode, but any grouping works).

        Returns
        -------
        dict[str, dict[str, bool]]
            ``{test_case_id: {sensor_name: detected, ...}}``.
        """
        # Collect all sensors and per-test-case observed sensors.
        all_sensors: set[str] = set()
        tc_sensors: dict[str, set[str]] = defaultdict(set)

        for grp in groups:
            for evt in grp.events:
                tc_id = self._resolve_test_case_id(evt)
                all_sensors.add(evt.source)
                tc_sensors[tc_id].add(evt.source)

        # Also include expected sensors so "missed" shows up.
        all_sensors |= self.expected_sources

        summary: dict[str, dict[str, bool]] = {}
        for tc_id, observed in tc_sensors.items():
            summary[tc_id] = {
                sensor: sensor in observed for sensor in sorted(all_sensors)
            }
        return summary

    # ------------------------------------------------------------------
    # Detection chain analysis
    # ------------------------------------------------------------------

    def find_detection_chains(
        self,
        events: list[NormalizedEvent],
        min_chain_length: int = 2,
    ) -> list[DetectionChain]:
        """Find ordered sequences of related events across different sensors.

        Events are considered *related* when they share a process-tree
        relationship (same ``process_id`` or ``parent_process_id`` link)
        and originate from different sensors.

        Parameters
        ----------
        events:
            Flat list of normalized events to scan.
        min_chain_length:
            Minimum number of events required to form a chain.

        Returns
        -------
        list[DetectionChain]
        """
        if not events:
            return []

        # Build adjacency: group events that share a PID relationship.
        pid_to_events: dict[int, list[NormalizedEvent]] = defaultdict(list)
        for evt in events:
            if evt.process_id is not None:
                pid_to_events[evt.process_id].append(evt)

        # Build a graph of related PIDs via parent_process_id links.
        pid_graph: dict[int, set[int]] = defaultdict(set)
        for evt in events:
            if evt.process_id is not None and evt.parent_process_id is not None:
                pid_graph[evt.process_id].add(evt.parent_process_id)
                pid_graph[evt.parent_process_id].add(evt.process_id)

        # Find connected components of PIDs.
        visited: set[int] = set()
        components: list[set[int]] = []

        for pid in pid_to_events:
            if pid in visited:
                continue
            component: set[int] = set()
            stack = [pid]
            while stack:
                current = stack.pop()
                if current in visited:
                    continue
                visited.add(current)
                component.add(current)
                for neighbour in pid_graph.get(current, set()):
                    if neighbour not in visited:
                        stack.append(neighbour)
            components.append(component)

        # For each component, build a chain if multi-sensor.
        chains: list[DetectionChain] = []
        for component in components:
            component_events: list[NormalizedEvent] = []
            for pid in component:
                component_events.extend(pid_to_events.get(pid, []))
            # Deduplicate by event_id.
            seen_ids: set[str] = set()
            unique_events: list[NormalizedEvent] = []
            for evt in component_events:
                if evt.event_id not in seen_ids:
                    seen_ids.add(evt.event_id)
                    unique_events.append(evt)

            if len(unique_events) < min_chain_length:
                continue

            # Sort chronologically.
            unique_events.sort(key=lambda e: e.timestamp_utc or "")

            sensors = list(dict.fromkeys(e.source for e in unique_events))
            if len(sensors) < 2:
                continue  # Must span multiple sensors.

            pids = {
                e.process_id
                for e in unique_events
                if e.process_id is not None
            }

            time_span = 0.0
            first_ts = self._parse_ts(unique_events[0].timestamp_utc)
            last_ts = self._parse_ts(unique_events[-1].timestamp_utc)
            if first_ts and last_ts:
                time_span = (last_ts - first_ts).total_seconds()

            chains.append(DetectionChain(
                chain_id=f"chain-{uuid.uuid4().hex[:8]}",
                events=unique_events,
                sensors_involved=sensors,
                time_span_seconds=time_span,
                process_ids=pids,
            ))

        # Sort chains by earliest event timestamp for deterministic output.
        chains.sort(key=lambda c: c.events[0].timestamp_utc if c.events else "")
        return chains

    # ------------------------------------------------------------------
    # Jaccard similarity for sensor overlap
    # ------------------------------------------------------------------

    def sensor_overlap(
        self, events: list[NormalizedEvent]
    ) -> dict[tuple[str, str], float]:
        """Compute pairwise Jaccard similarity between sensors' detection sets.

        The similarity is based on the sets of ``test_case_id`` values
        detected by each sensor.  ``J(A, B) = |A ∩ B| / |A ∪ B|``.

        Parameters
        ----------
        events:
            Flat list of normalized events.

        Returns
        -------
        dict[tuple[str, str], float]
            ``{(sensor_a, sensor_b): jaccard_index}`` for every ordered
            pair where ``sensor_a < sensor_b``.
        """
        sensor_tc: dict[str, set[str]] = defaultdict(set)
        for evt in events:
            tc_id = self._resolve_test_case_id(evt)
            if tc_id != "__no_test_case__":
                sensor_tc[evt.source].add(tc_id)

        sensors = sorted(sensor_tc.keys())
        result: dict[tuple[str, str], float] = {}
        for i, sa in enumerate(sensors):
            for sb in sensors[i + 1 :]:
                set_a = sensor_tc[sa]
                set_b = sensor_tc[sb]
                union = set_a | set_b
                if not union:
                    result[(sa, sb)] = 0.0
                else:
                    result[(sa, sb)] = len(set_a & set_b) / len(union)
        return result

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_test_case_id(evt: NormalizedEvent) -> str:
        """Return the test_case_id for an event, checking metadata fallbacks."""
        if evt.test_case_id:
            return evt.test_case_id
        # Fall back to extra/metadata if available.
        if isinstance(evt.extra, dict):
            meta = evt.extra.get("metadata", evt.extra)
            tc = meta.get("test_case_id")
            if tc:
                return str(tc)
        return "__no_test_case__"

    @staticmethod
    def _parse_ts(ts_str: str) -> Optional[datetime]:
        """Parse an ISO 8601 timestamp, defaulting to UTC when tz-naive."""
        if not ts_str:
            return None
        try:
            dt = datetime.fromisoformat(ts_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _make_group(
        key: str,
        events: list[NormalizedEvent],
        mode: CorrelationMode,
    ) -> CorrelatedGroup:
        """Create a :class:`CorrelatedGroup` from a bucket of events."""
        sorted_events = sorted(events, key=lambda e: e.timestamp_utc or "")
        sources = {e.source for e in sorted_events}
        pids = {
            e.process_id for e in sorted_events if e.process_id is not None
        }

        time_span = 0.0
        if len(sorted_events) >= 2:
            first = EventCorrelator._parse_ts(sorted_events[0].timestamp_utc)
            last = EventCorrelator._parse_ts(sorted_events[-1].timestamp_utc)
            if first and last:
                time_span = (last - first).total_seconds()

        return CorrelatedGroup(
            group_id=f"{mode.value}:{key}",
            mode=mode.value,
            key=key,
            events=sorted_events,
            time_span_seconds=time_span,
            sources_present=sources,
            process_ids=pids,
        )
