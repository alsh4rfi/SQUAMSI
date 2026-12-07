"""Unit tests for the tiered detection engine.

Tests each of the four detection tiers with synthetic event dictionaries
that simulate what telemetry would look like. No actual bypass code is
used -- all events are hand-crafted test fixtures.
"""

import sys
from pathlib import Path

import pytest

# Ensure src/ is on the path so we can import the modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from detection.engine import (
    DetectionEngine,
    DetectionResult,
    DetectionRule,
)


# ---------------------------------------------------------------------------
# Synthetic event fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def benign_events():
    """Events from a completely benign PowerShell session (Group A baseline)."""
    return [
        {
            "event_id": "evt-a01",
            "timestamp_utc": "2026-10-20T10:00:00.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 1000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": "Get-Date; Write-Output 'Hello World'",
            "indicator_tags": [],
        },
        {
            "event_id": "evt-a02",
            "timestamp_utc": "2026-10-20T10:00:01.000Z",
            "source": "Sysmon",
            "event_code": 1,
            "process_id": 1001,
            "parent_process_id": 1000,
            "image_name": "notepad.exe",
            "parent_image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "script_block_text": "",
            "indicator_tags": [],
        },
    ]


@pytest.fixture
def suspicious_string_events():
    """Events containing AMSI-related strings as inert data (Group B)."""
    return [
        {
            "event_id": "evt-b01",
            "timestamp_utc": "2026-10-20T10:05:00.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 2000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": (
                "$api1 = 'VirtualProtect'\n"
                "$api2 = 'GetProcAddress'\n"
                "$api3 = 'AmsiScanBuffer'\n"
                "Write-Output 'B01 test'"
            ),
            "indicator_tags": ["amsi-api-reference", "suspicious-string"],
        },
    ]


@pytest.fixture
def process_chain_events():
    """Events showing PowerShell spawning csc.exe (Group C/D)."""
    return [
        {
            "event_id": "evt-c01",
            "timestamp_utc": "2026-10-20T10:10:00.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 3000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": "Add-Type -TypeDefinition 'using System;'",
            "indicator_tags": ["add-type"],
        },
        {
            "event_id": "evt-c02",
            "timestamp_utc": "2026-10-20T10:10:02.000Z",
            "source": "Sysmon",
            "event_code": 1,
            "process_id": 3001,
            "parent_process_id": 3000,
            "image_name": "csc.exe",
            "parent_image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "script_block_text": "",
            "indicator_tags": ["compiler-process"],
        },
    ]


@pytest.fixture
def multi_sensor_events():
    """Events from multiple sensors for the same PID (Group D correlation)."""
    return [
        {
            "event_id": "evt-d01",
            "timestamp_utc": "2026-10-20T10:15:00.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 4000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": (
                "$api = 'AmsiScanBuffer'\n"
                "Write-Output 'correlation test'"
            ),
            "indicator_tags": ["amsi-keyword"],
        },
        {
            "event_id": "evt-d02",
            "timestamp_utc": "2026-10-20T10:15:01.000Z",
            "source": "PowerShell-ModuleLogging",
            "event_code": 4103,
            "process_id": 4000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": "",
            "indicator_tags": ["module-logging", "api-reference"],
        },
        {
            "event_id": "evt-d03",
            "timestamp_utc": "2026-10-20T10:15:02.000Z",
            "source": "Sysmon",
            "event_code": 1,
            "process_id": 4001,
            "parent_process_id": 4000,
            "image_name": "csc.exe",
            "parent_image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "script_block_text": "",
            "indicator_tags": ["compiler-child"],
        },
    ]


@pytest.fixture
def behavioural_chain_events():
    """Events forming a full behavioural chain (Group D/E analysis)."""
    return [
        {
            "event_id": "evt-chain-1",
            "timestamp_utc": "2026-10-20T10:20:00.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 5000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": (
                "$name = 'AmsiScanBuffer'\n"
                "$name2 = 'AmsiUtils'\n"
                "Write-Output 'step 1: amsi string references'"
            ),
            "indicator_tags": ["amsi-keyword"],
        },
        {
            "event_id": "evt-chain-2",
            "timestamp_utc": "2026-10-20T10:20:03.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 5000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": (
                "Add-Type -TypeDefinition @'\nusing System;\n'@"
            ),
            "indicator_tags": ["add-type", "compilation"],
        },
        {
            "event_id": "evt-chain-3",
            "timestamp_utc": "2026-10-20T10:20:06.000Z",
            "source": "PowerShell-ScriptBlock",
            "event_code": 4104,
            "process_id": 5000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": (
                "$result = 'VirtualProtect reference for analysis'\n"
                "Write-Output 'step 3: memory api reference'"
            ),
            "indicator_tags": ["memory-api"],
        },
    ]


@pytest.fixture
def defender_events():
    """Synthetic Defender detection events."""
    return [
        {
            "event_id": "evt-def-01",
            "timestamp_utc": "2026-10-20T10:25:00.000Z",
            "source": "Defender",
            "provider": "Microsoft-Windows-Windows Defender/Antimalware",
            "event_code": 1116,
            "process_id": 6000,
            "parent_process_id": 500,
            "image_name": "powershell.exe",
            "script_block_text": "",
            "indicator_tags": ["threat-detected"],
        },
    ]


# ---------------------------------------------------------------------------
# Engine initialisation
# ---------------------------------------------------------------------------

class TestEngineInit:
    """Tests for engine initialisation and rule loading."""

    def test_default_rules_loaded(self):
        engine = DetectionEngine()
        assert len(engine.rules) == 10

    def test_rules_cover_all_tiers(self):
        engine = DetectionEngine()
        tiers = {r.tier for r in engine.rules}
        assert tiers == {1, 2, 3, 4}

    def test_tier_counts(self):
        engine = DetectionEngine()
        for tier in (1, 2, 3, 4):
            rules = engine.get_rules_by_tier(tier)
            assert len(rules) >= 2, f"Tier {tier} should have at least 2 rules"

    def test_rule_summary(self):
        engine = DetectionEngine()
        summary = engine.get_rule_summary()
        assert summary["total_rules"] == 10
        assert 1 in summary["tiers"]
        assert 4 in summary["tiers"]

    def test_add_custom_rule(self):
        engine = DetectionEngine()
        custom = DetectionRule(
            rule_id="CUSTOM-001",
            title="Custom test rule",
            tier=1,
            description="A test rule.",
            evaluate=lambda events, tc_id: [],
        )
        engine.add_rule(custom)
        assert len(engine.rules) == 11


# ---------------------------------------------------------------------------
# Empty / no-match scenarios
# ---------------------------------------------------------------------------

class TestNoMatch:
    """Tests that benign events produce no detections."""

    def test_empty_events(self):
        engine = DetectionEngine()
        results = engine.evaluate([], "A01")
        assert results == []

    def test_benign_events_no_tier1(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, benign_events, "A01")
        assert len(results) == 0

    def test_benign_events_no_tier2(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(2, benign_events, "A01")
        assert len(results) == 0

    def test_benign_events_no_tier3(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(3, benign_events, "A01")
        assert len(results) == 0

    def test_benign_events_no_tier4(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(4, benign_events, "A01")
        assert len(results) == 0


# ---------------------------------------------------------------------------
# Tier 1 -- Basic keyword matching
# ---------------------------------------------------------------------------

class TestTier1:
    """Tests for Tier 1 basic keyword detection."""

    def test_amsi_keyword_detected(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, suspicious_string_events, "B01")
        amsi_results = [r for r in results if r.rule_id == "T1-001"]
        assert len(amsi_results) > 0
        assert all(r.detected for r in amsi_results)
        assert all(r.tier == 1 for r in amsi_results)

    def test_memory_api_keyword_detected(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, suspicious_string_events, "B01")
        memory_results = [r for r in results if r.rule_id == "T1-002"]
        assert len(memory_results) > 0
        # VirtualProtect and GetProcAddress should be matched.
        all_indicators = []
        for r in memory_results:
            all_indicators.extend(r.matched_indicators)
        assert any("virtualprotect" in ind for ind in all_indicators)

    def test_tier1_confidence_range(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, suspicious_string_events, "B01")
        for r in results:
            assert 0.0 <= r.confidence <= 1.0

    def test_tier1_has_timestamp(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, suspicious_string_events, "B01")
        for r in results:
            assert r.timestamp != ""

    def test_bypass_keyword_not_in_benign(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(1, benign_events, "A01")
        bypass_results = [r for r in results if r.rule_id == "T1-003"]
        assert len(bypass_results) == 0


# ---------------------------------------------------------------------------
# Tier 2 -- Contextual rules
# ---------------------------------------------------------------------------

class TestTier2:
    """Tests for Tier 2 contextual detection."""

    def test_scriptblock_suspicious_detected(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(2, suspicious_string_events, "B01")
        t2_001 = [r for r in results if r.rule_id == "T2-001"]
        assert len(t2_001) > 0
        assert all(r.tier == 2 for r in t2_001)
        # Should mention EventID=4104 in indicators.
        for r in t2_001:
            assert any("4104" in ind for ind in r.matched_indicators)

    def test_unexpected_child_process(self, process_chain_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(2, process_chain_events, "C01")
        t2_002 = [r for r in results if r.rule_id == "T2-002"]
        assert len(t2_002) > 0
        # csc.exe should be in matched indicators.
        all_indicators = []
        for r in t2_002:
            all_indicators.extend(r.matched_indicators)
        assert any("csc.exe" in ind for ind in all_indicators)

    def test_defender_alert_detected(self, defender_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(2, defender_events, "D03")
        t2_003 = [r for r in results if r.rule_id == "T2-003"]
        assert len(t2_003) > 0
        assert all(r.confidence >= 0.9 for r in t2_003)

    def test_tier2_higher_confidence_than_tier1(self, suspicious_string_events):
        engine = DetectionEngine()
        t1 = engine.evaluate_tier(1, suspicious_string_events, "B01")
        t2 = engine.evaluate_tier(2, suspicious_string_events, "B01")
        if t1 and t2:
            max_t1 = max(r.confidence for r in t1)
            max_t2 = max(r.confidence for r in t2)
            assert max_t2 >= max_t1


# ---------------------------------------------------------------------------
# Tier 3 -- Cross-event correlation
# ---------------------------------------------------------------------------

class TestTier3:
    """Tests for Tier 3 cross-event correlation."""

    def test_script_process_correlation(self, multi_sensor_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(3, multi_sensor_events, "D02")
        t3_001 = [r for r in results if r.rule_id == "T3-001"]
        assert len(t3_001) > 0
        assert all(r.tier == 3 for r in t3_001)

    def test_multi_sensor_correlation(self, multi_sensor_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(3, multi_sensor_events, "D02")
        t3_002 = [r for r in results if r.rule_id == "T3-002"]
        assert len(t3_002) > 0
        # Sensor field should contain '+' (multiple sources).
        for r in t3_002:
            assert "+" in r.sensor

    def test_no_correlation_single_event(self):
        """A single event cannot trigger cross-event correlation."""
        engine = DetectionEngine()
        single = [
            {
                "event_id": "evt-solo",
                "timestamp_utc": "2026-10-20T10:00:00.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 9000,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "Write-Output 'solo test'",
                "indicator_tags": [],
            },
        ]
        results = engine.evaluate_tier(3, single, "A01")
        assert len(results) == 0

    def test_correlation_requires_time_proximity(self):
        """Events too far apart in time should not correlate."""
        engine = DetectionEngine()
        events = [
            {
                "event_id": "evt-far-1",
                "timestamp_utc": "2026-10-20T10:00:00.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 8000,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "AmsiScanBuffer reference",
                "indicator_tags": ["amsi-keyword"],
            },
            {
                "event_id": "evt-far-2",
                "timestamp_utc": "2026-10-20T11:00:00.000Z",  # 1 hour later
                "source": "Sysmon",
                "event_code": 1,
                "process_id": 8001,
                "parent_process_id": 8000,
                "image_name": "csc.exe",
                "parent_image": "powershell.exe",
                "script_block_text": "",
                "indicator_tags": ["compiler"],
            },
        ]
        results = engine.evaluate_tier(3, events, "X01")
        t3_001 = [r for r in results if r.rule_id == "T3-001"]
        assert len(t3_001) == 0


# ---------------------------------------------------------------------------
# Tier 4 -- Behavioural sequence detection
# ---------------------------------------------------------------------------

class TestTier4:
    """Tests for Tier 4 behavioural sequence detection."""

    def test_type_load_memory_change(self, process_chain_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(4, process_chain_events, "C01")
        t4_001 = [r for r in results if r.rule_id == "T4-001"]
        assert len(t4_001) > 0
        assert all(r.confidence >= 0.9 for r in t4_001)

    def test_full_bypass_chain(self, behavioural_chain_events):
        engine = DetectionEngine()
        results = engine.evaluate_tier(4, behavioural_chain_events, "D03")
        t4_002 = [r for r in results if r.rule_id == "T4-002"]
        assert len(t4_002) > 0
        assert all(r.confidence >= 0.95 for r in t4_002)
        # Should mention all three steps.
        for r in t4_002:
            indicator_text = " ".join(r.matched_indicators)
            assert "step1" in indicator_text
            assert "step2" in indicator_text
            assert "step3" in indicator_text

    def test_no_chain_without_all_steps(self):
        """Missing a step in the chain should not trigger T4-002."""
        engine = DetectionEngine()
        # Only step 1 and step 3, missing step 2.
        events = [
            {
                "event_id": "evt-partial-1",
                "timestamp_utc": "2026-10-20T10:30:00.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 7000,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "AmsiScanBuffer inert string",
                "indicator_tags": ["amsi-keyword"],
            },
            {
                "event_id": "evt-partial-3",
                "timestamp_utc": "2026-10-20T10:30:05.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 7000,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "VirtualProtect analysis reference",
                "indicator_tags": ["memory-api"],
            },
        ]
        results = engine.evaluate_tier(4, events, "X01")
        t4_002 = [r for r in results if r.rule_id == "T4-002"]
        assert len(t4_002) == 0

    def test_chain_requires_correct_order(self):
        """Steps out of order should not trigger T4-002."""
        engine = DetectionEngine()
        events = [
            {
                "event_id": "evt-rev-3",
                "timestamp_utc": "2026-10-20T10:30:00.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 7500,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "VirtualProtect analysis",
                "indicator_tags": ["memory-api"],
            },
            {
                "event_id": "evt-rev-2",
                "timestamp_utc": "2026-10-20T10:30:03.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 7500,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "Add-Type compilation step",
                "indicator_tags": ["compilation"],
            },
            {
                "event_id": "evt-rev-1",
                "timestamp_utc": "2026-10-20T10:30:06.000Z",
                "source": "PowerShell-ScriptBlock",
                "event_code": 4104,
                "process_id": 7500,
                "parent_process_id": 500,
                "image_name": "powershell.exe",
                "script_block_text": "AmsiScanBuffer string",
                "indicator_tags": ["amsi-keyword"],
            },
        ]
        results = engine.evaluate_tier(4, events, "X01")
        t4_002 = [r for r in results if r.rule_id == "T4-002"]
        assert len(t4_002) == 0


# ---------------------------------------------------------------------------
# DetectionResult data model
# ---------------------------------------------------------------------------

class TestDetectionResult:
    """Tests for the DetectionResult dataclass."""

    def test_to_dict(self):
        r = DetectionResult(
            test_case_id="B01",
            detected=True,
            tier=1,
            rule_id="T1-001",
            confidence=0.4,
            matched_indicators=["amsi"],
            sensor="PowerShell-ScriptBlock",
            timestamp="2026-10-20T10:05:00.000Z",
        )
        d = r.to_dict()
        assert d["test_case_id"] == "B01"
        assert d["detected"] is True
        assert d["tier"] == 1
        assert d["confidence"] == 0.4

    def test_default_fields(self):
        r = DetectionResult(
            test_case_id="A01",
            detected=False,
            tier=1,
            rule_id="T1-001",
            confidence=0.0,
        )
        assert r.matched_indicators == []
        assert r.sensor == ""
        assert r.timestamp == ""


# ---------------------------------------------------------------------------
# Full-stack evaluation (all tiers combined)
# ---------------------------------------------------------------------------

class TestFullEvaluation:
    """Tests that run all tiers against an event set."""

    def test_full_eval_suspicious(self, suspicious_string_events):
        engine = DetectionEngine()
        results = engine.evaluate(suspicious_string_events, "B01")
        assert len(results) > 0
        tiers_seen = {r.tier for r in results}
        # At minimum tier 1 and tier 2 should fire.
        assert 1 in tiers_seen
        assert 2 in tiers_seen

    def test_full_eval_benign_minimal(self, benign_events):
        engine = DetectionEngine()
        results = engine.evaluate(benign_events, "A01")
        # Benign events should produce zero or very few matches.
        assert len(results) == 0

    def test_full_eval_chain(self, behavioural_chain_events):
        engine = DetectionEngine()
        results = engine.evaluate(behavioural_chain_events, "D03")
        # Should trigger at multiple tiers.
        tiers_seen = {r.tier for r in results}
        assert len(tiers_seen) >= 2

    def test_evaluate_tier_filters(self, suspicious_string_events):
        engine = DetectionEngine()
        t1 = engine.evaluate_tier(1, suspicious_string_events, "B01")
        t2 = engine.evaluate_tier(2, suspicious_string_events, "B01")
        all_results = engine.evaluate(suspicious_string_events, "B01")
        # Tier-specific results should be subsets of the full evaluation.
        assert len(t1) + len(t2) <= len(all_results)
