"""Tiered detection engine for AMSI research telemetry analysis.

Evaluates normalised telemetry events against detection rules organised
into four tiers of increasing sophistication:

  Tier 1 -- Basic:       Simple keyword presence matching in event fields.
  Tier 2 -- Contextual:  Combines event metadata (source, EventID, timing)
                          with content patterns.
  Tier 3 -- Correlated:  Cross-event correlation linking events across
                          sensors by timestamp proximity and process ID.
  Tier 4 -- Behavioural: Ordered sequence detection identifying multi-step
                          behavioural chains across events.

All rules are ANALYSIS ONLY -- they examine telemetry and detection
patterns, never execute or generate bypass code.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class DetectionResult:
    """Result of evaluating a single detection rule against events.

    Attributes:
        test_case_id: The test case these events belong to.
        detected: Whether the rule matched (True) or not (False).
        tier: Detection tier (1-4).
        rule_id: Identifier of the rule that produced this result.
        confidence: Confidence score from 0.0 (lowest) to 1.0 (highest).
        matched_indicators: List of indicator descriptions that matched.
        sensor: The sensor source(s) that contributed to the match.
        timestamp: Timestamp of the primary matched event.
    """

    test_case_id: str
    detected: bool
    tier: int
    rule_id: str
    confidence: float
    matched_indicators: list[str] = field(default_factory=list)
    sensor: str = ""
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_case_id": self.test_case_id,
            "detected": self.detected,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "confidence": self.confidence,
            "matched_indicators": list(self.matched_indicators),
            "sensor": self.sensor,
            "timestamp": self.timestamp,
        }


@dataclass
class DetectionRule:
    """A detection rule that can evaluate events for a specific test case.

    Attributes:
        rule_id: Unique rule identifier (e.g. "T1-001").
        title: Short human-readable title.
        tier: Detection tier (1-4).
        description: What the rule detects and how.
        evaluate: Callable(events, test_case_id) -> list[DetectionResult].
    """

    rule_id: str
    title: str
    tier: int
    description: str
    evaluate: Callable[..., list[DetectionResult]] = field(
        compare=False, repr=False
    )


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

def _extract_content(event: dict[str, Any]) -> str:
    """Extract all searchable text content from an event dictionary.

    Checks common fields that may contain log content: script_block_text,
    command_line, message, and indicator_tags. Also scans raw_event if
    present.
    """
    parts: list[str] = []
    for key in (
        "script_block_text",
        "command_line",
        "message",
        "description",
        "ScriptBlockText",
        "CommandLine",
    ):
        val = event.get(key)
        if val:
            parts.append(str(val))

    tags = event.get("indicator_tags")
    if isinstance(tags, list):
        parts.append(" ".join(str(t) for t in tags))

    raw = event.get("raw_event")
    if isinstance(raw, dict):
        for val in raw.values():
            if isinstance(val, str):
                parts.append(val)

    return " ".join(parts)


def _parse_timestamp(ts_str: str) -> datetime | None:
    """Parse an ISO-format timestamp string to a timezone-aware datetime."""
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Tier 1 -- Basic keyword matching
# ---------------------------------------------------------------------------

_AMSI_KEYWORDS: list[str] = [
    "amsi",
    "amsiscanbuffer",
    "amsiinitialize",
    "amsiutils",
    "amsicontext",
    "amsiopensession",
]

_MEMORY_API_KEYWORDS: list[str] = [
    "virtualprotect",
    "virtualalloc",
    "getprocaddress",
    "writeprocessmemory",
    "ntwritevirtualmemory",
]

_BYPASS_KEYWORDS: list[str] = [
    "bypass",
    "patch scan",
    "unhook",
    "disable monitoring",
]


def _tier1_amsi_keywords(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 1: Detect presence of AMSI-related keywords in event content."""
    results: list[DetectionResult] = []
    for event in events:
        content = _extract_content(event).lower()
        matched = [k for k in _AMSI_KEYWORDS if k in content]
        if matched:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=1,
                    rule_id="T1-001",
                    confidence=0.4,
                    matched_indicators=matched,
                    sensor=event.get("source", "unknown"),
                    timestamp=event.get("timestamp_utc", ""),
                )
            )
    return results


def _tier1_memory_api_keywords(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 1: Detect presence of memory-API keywords in event content."""
    results: list[DetectionResult] = []
    for event in events:
        content = _extract_content(event).lower()
        matched = [k for k in _MEMORY_API_KEYWORDS if k in content]
        if matched:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=1,
                    rule_id="T1-002",
                    confidence=0.3,
                    matched_indicators=matched,
                    sensor=event.get("source", "unknown"),
                    timestamp=event.get("timestamp_utc", ""),
                )
            )
    return results


def _tier1_bypass_keywords(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 1: Detect presence of bypass-related keywords in event content."""
    results: list[DetectionResult] = []
    for event in events:
        content = _extract_content(event).lower()
        matched = [k for k in _BYPASS_KEYWORDS if k in content]
        if matched:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=1,
                    rule_id="T1-003",
                    confidence=0.5,
                    matched_indicators=matched,
                    sensor=event.get("source", "unknown"),
                    timestamp=event.get("timestamp_utc", ""),
                )
            )
    return results


# ---------------------------------------------------------------------------
# Tier 2 -- Contextual rules
# ---------------------------------------------------------------------------

def _tier2_scriptblock_suspicious(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 2: PowerShell ScriptBlock (EventID 4104) containing AMSI keywords.

    Higher confidence than Tier 1 because we require specific event context
    (ScriptBlock Logging) alongside keyword presence.
    """
    results: list[DetectionResult] = []
    suspicious = _AMSI_KEYWORDS + _MEMORY_API_KEYWORDS
    for event in events:
        event_code = event.get("event_code")
        if event_code != 4104:
            continue
        content = _extract_content(event).lower()
        matched = [k for k in suspicious if k in content]
        if matched:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=2,
                    rule_id="T2-001",
                    confidence=0.7,
                    matched_indicators=[
                        f"EventID=4104",
                        *matched,
                    ],
                    sensor=event.get("source", "ScriptBlock"),
                    timestamp=event.get("timestamp_utc", ""),
                )
            )
    return results


_SUSPICIOUS_CHILD_PROCESSES: set[str] = {
    "csc.exe",
    "cvtres.exe",
    "vbc.exe",
    "msbuild.exe",
}


def _tier2_unexpected_child_process(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 2: PowerShell spawning unexpected child processes.

    Looks for process-creation events (Security 4688 or Sysmon Event 1)
    where the parent is powershell.exe and the child is a compiler or
    build tool (csc.exe, cvtres.exe, etc.).
    """
    results: list[DetectionResult] = []
    for event in events:
        event_code = event.get("event_code")
        if event_code not in (4688, 1):
            continue

        parent = str(event.get("parent_image", "")).lower()
        if not parent:
            parent = str(event.get("ParentImage", "")).lower()

        child = str(event.get("image_name", "")).lower()
        if not child:
            child = str(event.get("Image", "")).lower()

        parent_base = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        child_base = child.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

        if "powershell" in parent_base and child_base in _SUSPICIOUS_CHILD_PROCESSES:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=2,
                    rule_id="T2-002",
                    confidence=0.6,
                    matched_indicators=[
                        f"parent={parent_base}",
                        f"child={child_base}",
                        f"EventID={event_code}",
                    ],
                    sensor=event.get("source", "unknown"),
                    timestamp=event.get("timestamp_utc", ""),
                )
            )
    return results


def _tier2_defender_alert(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 2: Microsoft Defender detection events (EventID 1116/1117).

    High confidence because Defender's own engine determined a threat.
    """
    results: list[DetectionResult] = []
    for event in events:
        event_code = event.get("event_code")
        if event_code not in (1116, 1117):
            continue

        source = str(event.get("source", "")).lower()
        provider = str(event.get("provider", "")).lower()
        if "defender" not in source and "antimalware" not in provider:
            continue

        results.append(
            DetectionResult(
                test_case_id=test_case_id,
                detected=True,
                tier=2,
                rule_id="T2-003",
                confidence=0.9,
                matched_indicators=[
                    f"EventID={event_code}",
                    f"source={source}",
                ],
                sensor="Defender",
                timestamp=event.get("timestamp_utc", ""),
            )
        )
    return results


# ---------------------------------------------------------------------------
# Tier 3 -- Cross-event correlation
# ---------------------------------------------------------------------------

_CORRELATION_WINDOW_SECONDS: float = 5.0


def _tier3_script_process_correlation(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 3: Correlate suspicious ScriptBlock content with process creation.

    Finds pairs of events where:
      (a) A ScriptBlock event (4104) contains AMSI or memory-API keywords, AND
      (b) A process-creation event (4688 or Sysmon 1) occurs within the
          correlation time window for the same process tree.
    """
    results: list[DetectionResult] = []
    suspicious_kw = _AMSI_KEYWORDS + _MEMORY_API_KEYWORDS

    # Collect suspicious script events.
    script_events: list[dict[str, Any]] = []
    for evt in events:
        if evt.get("event_code") == 4104:
            content = _extract_content(evt).lower()
            if any(k in content for k in suspicious_kw):
                script_events.append(evt)

    # Collect process-creation events.
    proc_events: list[dict[str, Any]] = []
    for evt in events:
        if evt.get("event_code") in (4688, 1):
            proc_events.append(evt)

    window = timedelta(seconds=_CORRELATION_WINDOW_SECONDS)

    for s_evt in script_events:
        s_ts = _parse_timestamp(s_evt.get("timestamp_utc", ""))
        if not s_ts:
            continue
        s_pid = s_evt.get("process_id")

        for p_evt in proc_events:
            p_ts = _parse_timestamp(p_evt.get("timestamp_utc", ""))
            if not p_ts:
                continue
            if abs(p_ts - s_ts) > window:
                continue

            # Check process relationship (same PID or parent-child).
            p_pid = p_evt.get("process_id")
            p_parent = p_evt.get("parent_process_id")
            if s_pid is not None and (p_parent == s_pid or p_pid == s_pid):
                content = _extract_content(s_evt).lower()
                matched_kw = [k for k in suspicious_kw if k in content]
                results.append(
                    DetectionResult(
                        test_case_id=test_case_id,
                        detected=True,
                        tier=3,
                        rule_id="T3-001",
                        confidence=0.8,
                        matched_indicators=[
                            f"script_pid={s_pid}",
                            f"proc_image={p_evt.get('image_name', 'unknown')}",
                            *matched_kw[:3],
                        ],
                        sensor=(
                            f"{s_evt.get('source', 'unknown')}"
                            f"+{p_evt.get('source', 'unknown')}"
                        ),
                        timestamp=s_evt.get("timestamp_utc", ""),
                    )
                )

    return results


def _tier3_multi_sensor_correlation(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 3: Multiple sensors reporting indicators for the same PID.

    Triggers when two or more distinct sensor sources report indicator-tagged
    events for the same process ID within the correlation time window.
    """
    results: list[DetectionResult] = []
    window = timedelta(seconds=_CORRELATION_WINDOW_SECONDS)

    # Group events by PID that have indicator tags.
    pid_events: dict[int, list[dict[str, Any]]] = {}
    for evt in events:
        pid = evt.get("process_id")
        tags = evt.get("indicator_tags")
        if pid is not None and tags:
            pid_events.setdefault(pid, []).append(evt)

    for pid, evts in pid_events.items():
        if len(evts) < 2:
            continue
        # Sort by timestamp.
        evts_sorted = sorted(evts, key=lambda e: e.get("timestamp_utc", ""))
        sources_seen: set[str] = set()
        matched_indicators: list[str] = []
        base_ts = _parse_timestamp(evts_sorted[0].get("timestamp_utc", ""))

        for evt in evts_sorted:
            evt_ts = _parse_timestamp(evt.get("timestamp_utc", ""))
            if base_ts and evt_ts and (evt_ts - base_ts) > window:
                break
            source = evt.get("source", "unknown")
            sources_seen.add(source)
            tags = evt.get("indicator_tags", [])
            for tag in tags[:2]:
                matched_indicators.append(f"{source}:{tag}")

        if len(sources_seen) >= 2:
            results.append(
                DetectionResult(
                    test_case_id=test_case_id,
                    detected=True,
                    tier=3,
                    rule_id="T3-002",
                    confidence=0.85,
                    matched_indicators=matched_indicators,
                    sensor="+".join(sorted(sources_seen)),
                    timestamp=evts_sorted[0].get("timestamp_utc", ""),
                )
            )

    return results


# ---------------------------------------------------------------------------
# Tier 4 -- Behavioural sequence detection
# ---------------------------------------------------------------------------

def _tier4_type_load_memory_change(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 4: Add-Type compilation followed by memory protection change.

    Detects the ordered sequence:
      Step 1  ScriptBlock content referencing Add-Type or compilation
      Step 2  Process-creation of csc.exe/cvtres.exe OR VirtualProtect reference
    Both steps must occur within the correlation window and share a process tree.
    """
    results: list[DetectionResult] = []
    window = timedelta(seconds=_CORRELATION_WINDOW_SECONDS * 2)  # wider for sequences

    add_type_re = re.compile(r"add-type|csharp|compilation", re.IGNORECASE)
    memory_re = re.compile(r"virtualprotect|virtualalloc|memory.?protect", re.IGNORECASE)

    # Find step-1 events (Add-Type / compilation references).
    step1: list[dict[str, Any]] = []
    for evt in events:
        content = _extract_content(evt)
        if add_type_re.search(content):
            step1.append(evt)

    # Find step-2 events (memory change or compiler child process).
    step2: list[dict[str, Any]] = []
    for evt in events:
        content = _extract_content(evt)
        image = str(evt.get("image_name", "")).lower()
        image_base = image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        if memory_re.search(content) or image_base in _SUSPICIOUS_CHILD_PROCESSES:
            step2.append(evt)

    for s1 in step1:
        s1_ts = _parse_timestamp(s1.get("timestamp_utc", ""))
        if not s1_ts:
            continue
        s1_pid = s1.get("process_id")

        for s2 in step2:
            s2_ts = _parse_timestamp(s2.get("timestamp_utc", ""))
            if not s2_ts:
                continue
            # Step 2 must follow step 1.
            delta = s2_ts - s1_ts
            if delta < timedelta(0) or delta > window:
                continue
            # Process relationship check.
            s2_pid = s2.get("process_id")
            s2_parent = s2.get("parent_process_id")
            if s1_pid is not None and (s2_parent == s1_pid or s2_pid == s1_pid):
                results.append(
                    DetectionResult(
                        test_case_id=test_case_id,
                        detected=True,
                        tier=4,
                        rule_id="T4-001",
                        confidence=0.9,
                        matched_indicators=[
                            f"step1=compilation_ref_pid={s1_pid}",
                            f"step2=memory_or_compiler_pid={s2_pid}",
                            f"delta={delta.total_seconds():.1f}s",
                        ],
                        sensor=(
                            f"{s1.get('source', 'unknown')}"
                            f"+{s2.get('source', 'unknown')}"
                        ),
                        timestamp=s1.get("timestamp_utc", ""),
                    )
                )

    return results


def _tier4_full_bypass_chain(
    events: list[dict[str, Any]], test_case_id: str
) -> list[DetectionResult]:
    """Tier 4: Full behavioural chain detection.

    Detects the ordered three-step sequence:
      Step 1  Suspicious API string references (AMSI keywords)
      Step 2  Compilation or type-loading activity (Add-Type, csc.exe)
      Step 3  Memory API references (VirtualProtect, VirtualAlloc)

    All three steps must occur in order within the extended window and
    share a process tree. This is the highest-confidence detection rule.
    """
    results: list[DetectionResult] = []
    window = timedelta(seconds=_CORRELATION_WINDOW_SECONDS * 3)

    add_type_re = re.compile(r"add-type|csharp|compilation", re.IGNORECASE)
    memory_re = re.compile(r"virtualprotect|virtualalloc|memory.?protect", re.IGNORECASE)

    # Classify events into the three steps.
    step1_events: list[dict[str, Any]] = []
    step2_events: list[dict[str, Any]] = []
    step3_events: list[dict[str, Any]] = []

    for evt in events:
        content = _extract_content(evt).lower()
        if any(k in content for k in _AMSI_KEYWORDS):
            step1_events.append(evt)
        if add_type_re.search(content):
            step2_events.append(evt)
        if memory_re.search(content):
            step3_events.append(evt)

    for s1 in step1_events:
        s1_ts = _parse_timestamp(s1.get("timestamp_utc", ""))
        if not s1_ts:
            continue
        s1_pid = s1.get("process_id")

        for s2 in step2_events:
            s2_ts = _parse_timestamp(s2.get("timestamp_utc", ""))
            if not s2_ts:
                continue
            # Step 2 must follow step 1.
            if s2_ts < s1_ts or (s2_ts - s1_ts) > window:
                continue
            s2_pid = s2.get("process_id")
            s2_parent = s2.get("parent_process_id")

            for s3 in step3_events:
                s3_ts = _parse_timestamp(s3.get("timestamp_utc", ""))
                if not s3_ts:
                    continue
                # Step 3 must follow step 2.
                if s3_ts < s2_ts or (s3_ts - s1_ts) > window:
                    continue
                s3_pid = s3.get("process_id")
                s3_parent = s3.get("parent_process_id")

                # At least two of the three share a process tree.
                pids = {s1_pid, s2_pid, s3_pid} - {None}
                parents = {
                    s2_parent,
                    s3_parent,
                } - {None}
                if pids & parents or len(pids) == 1:
                    total_delta = (s3_ts - s1_ts).total_seconds()
                    sources = {
                        s1.get("source", "unknown"),
                        s2.get("source", "unknown"),
                        s3.get("source", "unknown"),
                    }
                    results.append(
                        DetectionResult(
                            test_case_id=test_case_id,
                            detected=True,
                            tier=4,
                            rule_id="T4-002",
                            confidence=0.95,
                            matched_indicators=[
                                f"step1=amsi_strings_pid={s1_pid}",
                                f"step2=compilation_pid={s2_pid}",
                                f"step3=memory_api_pid={s3_pid}",
                                f"chain_duration={total_delta:.1f}s",
                            ],
                            sensor="+".join(sorted(sources)),
                            timestamp=s1.get("timestamp_utc", ""),
                        )
                    )
                    # Only report the first complete chain per step-1 event.
                    return results

    return results


# ---------------------------------------------------------------------------
# Default rule catalogue
# ---------------------------------------------------------------------------

def _build_default_rules() -> list[DetectionRule]:
    """Construct the default set of detection rules (10 rules, 2-3 per tier)."""
    return [
        # Tier 1 -- Basic keyword matching
        DetectionRule(
            rule_id="T1-001",
            title="AMSI keyword detection",
            tier=1,
            description=(
                "Searches event content for AMSI-related keywords: amsi, "
                "amsiscanbuffer, amsiinitialize, amsiutils, amsicontext, "
                "amsiopensession."
            ),
            evaluate=_tier1_amsi_keywords,
        ),
        DetectionRule(
            rule_id="T1-002",
            title="Memory API keyword detection",
            tier=1,
            description=(
                "Searches event content for memory-API keywords: virtualprotect, "
                "virtualalloc, getprocaddress, writeprocessmemory, "
                "ntwritevirtualmemory."
            ),
            evaluate=_tier1_memory_api_keywords,
        ),
        DetectionRule(
            rule_id="T1-003",
            title="Bypass keyword detection",
            tier=1,
            description=(
                "Searches event content for bypass-related keywords: bypass, "
                "patch scan, unhook, disable monitoring."
            ),
            evaluate=_tier1_bypass_keywords,
        ),
        # Tier 2 -- Contextual rules
        DetectionRule(
            rule_id="T2-001",
            title="ScriptBlock with suspicious content",
            tier=2,
            description=(
                "Requires EventID 4104 (PowerShell ScriptBlock Logging) AND "
                "AMSI or memory-API keywords in the script block content. "
                "Higher confidence than pure keyword matching."
            ),
            evaluate=_tier2_scriptblock_suspicious,
        ),
        DetectionRule(
            rule_id="T2-002",
            title="Unexpected child process from PowerShell",
            tier=2,
            description=(
                "Looks for process-creation events (Security 4688 or Sysmon 1) "
                "where powershell.exe spawns a compiler or build tool "
                "(csc.exe, cvtres.exe, vbc.exe, msbuild.exe)."
            ),
            evaluate=_tier2_unexpected_child_process,
        ),
        DetectionRule(
            rule_id="T2-003",
            title="Defender detection event",
            tier=2,
            description=(
                "Matches Microsoft Defender Antivirus detection events "
                "(EventID 1116 threat detected, 1117 threat action taken). "
                "High confidence since Defender's engine made the determination."
            ),
            evaluate=_tier2_defender_alert,
        ),
        # Tier 3 -- Cross-event correlation
        DetectionRule(
            rule_id="T3-001",
            title="Script content + process creation correlation",
            tier=3,
            description=(
                "Correlates ScriptBlock events containing suspicious content "
                "with process-creation events within a time window, linked by "
                "process ID or parent-child relationship."
            ),
            evaluate=_tier3_script_process_correlation,
        ),
        DetectionRule(
            rule_id="T3-002",
            title="Multi-sensor indicator correlation",
            tier=3,
            description=(
                "Triggers when two or more distinct sensor sources report "
                "indicator-tagged events for the same process ID within the "
                "correlation time window."
            ),
            evaluate=_tier3_multi_sensor_correlation,
        ),
        # Tier 4 -- Behavioural sequence detection
        DetectionRule(
            rule_id="T4-001",
            title="Type loading then memory protection change",
            tier=4,
            description=(
                "Detects the ordered sequence: Add-Type / compilation "
                "reference followed by VirtualProtect / memory change, "
                "within a time window and sharing a process tree."
            ),
            evaluate=_tier4_type_load_memory_change,
        ),
        DetectionRule(
            rule_id="T4-002",
            title="Full behavioural bypass chain",
            tier=4,
            description=(
                "Detects a three-step ordered sequence: (1) AMSI keyword "
                "strings, (2) compilation / type-loading activity, "
                "(3) memory API references. Highest confidence rule requiring "
                "all three stages in order within the same process tree."
            ),
            evaluate=_tier4_full_bypass_chain,
        ),
    ]


# ---------------------------------------------------------------------------
# Detection engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """Tiered detection engine that evaluates rules against telemetry events.

    The engine loads a default set of 10 rules across 4 tiers and supports
    adding custom rules. It can evaluate all tiers at once or a single tier.

    Example::

        engine = DetectionEngine()
        events = [{"event_code": 4104, "script_block_text": "AmsiScanBuffer", ...}]
        results = engine.evaluate(events, test_case_id="B01")
        for r in results:
            print(f"[Tier {r.tier}] {r.rule_id}: detected={r.detected} conf={r.confidence}")
    """

    def __init__(self) -> None:
        self.rules: list[DetectionRule] = []
        self.load_default_rules()

    def evaluate(
        self,
        events: list[dict[str, Any]],
        test_case_id: str,
    ) -> list[DetectionResult]:
        """Run all tiers against the events for a test case.

        Args:
            events: List of normalised event dictionaries.
            test_case_id: Identifier of the test case being evaluated.

        Returns:
            All DetectionResults from every rule that matched.
        """
        results: list[DetectionResult] = []
        for rule in self.rules:
            try:
                rule_results = rule.evaluate(events, test_case_id)
                results.extend(rule_results)
            except Exception:
                logger.exception(
                    "Rule %s raised an exception during evaluation",
                    rule.rule_id,
                )
        return results

    def evaluate_tier(
        self,
        tier: int,
        events: list[dict[str, Any]],
        test_case_id: str,
    ) -> list[DetectionResult]:
        """Run only rules from a specific tier.

        Args:
            tier: Detection tier (1-4).
            events: List of normalised event dictionaries.
            test_case_id: Identifier of the test case being evaluated.

        Returns:
            DetectionResults from rules in the specified tier.
        """
        results: list[DetectionResult] = []
        for rule in self.rules:
            if rule.tier != tier:
                continue
            try:
                rule_results = rule.evaluate(events, test_case_id)
                results.extend(rule_results)
            except Exception:
                logger.exception(
                    "Rule %s (tier %d) raised an exception", rule.rule_id, tier
                )
        return results

    def load_default_rules(self) -> None:
        """Load the built-in detection rules for each tier.

        Replaces any previously loaded rules with the default catalogue.
        """
        self.rules = _build_default_rules()
        logger.info("Loaded %d default detection rules", len(self.rules))

    def add_rule(self, rule: DetectionRule) -> None:
        """Add a custom detection rule.

        Args:
            rule: A DetectionRule instance with an evaluate callable.
        """
        self.rules.append(rule)
        logger.info("Added rule %s (tier %d)", rule.rule_id, rule.tier)

    def get_rules_by_tier(self, tier: int) -> list[DetectionRule]:
        """Return all rules belonging to the given tier.

        Args:
            tier: Detection tier (1-4).

        Returns:
            List of DetectionRule instances for that tier.
        """
        return [r for r in self.rules if r.tier == tier]

    def get_rule_summary(self) -> dict[str, Any]:
        """Return a summary of loaded rules grouped by tier.

        Returns:
            Dictionary with tier counts and rule IDs per tier.
        """
        tiers: dict[int, list[str]] = {}
        for rule in self.rules:
            tiers.setdefault(rule.tier, []).append(rule.rule_id)
        return {
            "total_rules": len(self.rules),
            "tiers": {
                tier: {"count": len(ids), "rule_ids": ids}
                for tier, ids in sorted(tiers.items())
            },
        }
