"""Experimental variant engine: defines the 23-test experimental matrix.

Defines TestVariant dataclasses for each test case across 5 variant groups:
  Group A -- Baseline Benign (A01-A05): Normal PowerShell operations that
      should NOT trigger detection. Establish false-positive baselines.
  Group B -- Suspicious Behaviour (B01-B05): Operations that look suspicious
      but are legitimate. Test detection specificity.
  Group C -- Sensor Visibility (C01-C05): Targeted operations that test
      whether specific telemetry sources capture events. ANALYSIS ONLY.
  Group D -- Detection Logic (D01-D03): Operations that combine indicators
      from multiple sensors to test correlation rules.
  Group E -- Ablation (E01-E05): Each runs with ONE sensor isolated to
      measure individual sensor contribution.

All test variants are ANALYSIS ONLY -- they define expected detection outcomes
and sensor requirements for the experimental matrix, without containing any
actual bypass code.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from .safety import PROHIBITED_PATTERNS, PROHIBITED_KEYWORDS

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Canonical sensor identifiers used across the platform.
# ---------------------------------------------------------------------------
ALL_SENSORS: list[str] = [
    "ScriptBlock-4104",
    "Module-4103",
    "Security-4688",
    "Sysmon",
    "Defender",
]


# ---------------------------------------------------------------------------
# High-level variant group profiles (kept for backward compatibility).
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VariantProfile:
    """High-level description of a variant group (A-E)."""

    variant_id: str
    name: str
    description: str
    active_behaviors: tuple[str, ...]
    detection_tier: str
    expected_telemetry_sources: tuple[str, ...]
    hypothesis: str
    controlled_variables: dict[str, Any] = field(default_factory=dict)

    @property
    def behavior_count(self) -> int:
        return len(self.active_behaviors)

    def has_behavior(self, behavior: str) -> bool:
        return behavior in self.active_behaviors

    def to_dict(self) -> dict[str, Any]:
        return {
            "variant_id": self.variant_id,
            "name": self.name,
            "description": self.description,
            "active_behaviors": list(self.active_behaviors),
            "detection_tier": self.detection_tier,
            "expected_telemetry_sources": list(self.expected_telemetry_sources),
            "hypothesis": self.hypothesis,
            "controlled_variables": dict(self.controlled_variables),
        }


VARIANT_A = VariantProfile(
    variant_id="A",
    name="Baseline (Benign)",
    description=(
        "No suspicious indicators. Only benign PowerShell commands. "
        "Establishes the false-positive rate for each sensor."
    ),
    active_behaviors=("benign_commands", "normal_process_creation"),
    detection_tier="basic",
    expected_telemetry_sources=("ScriptBlock-4104", "Module-4103"),
    hypothesis=(
        "Benign PowerShell activity produces normal telemetry without "
        "triggering detection rules, establishing the false-positive baseline."
    ),
    controlled_variables={
        "script_content": "benign_only",
        "api_references": "none",
        "compilation": False,
        "memory_api": False,
    },
)

VARIANT_B = VariantProfile(
    variant_id="B",
    name="Suspicious Behaviour (Specificity Test)",
    description=(
        "Operations that LOOK suspicious but are legitimate. "
        "Tests detection specificity and false-positive characteristics."
    ),
    active_behaviors=(
        "amsi_string_reference",
        "api_name_mention",
        "encoded_commands",
        "reflection_patterns",
    ),
    detection_tier="basic",
    expected_telemetry_sources=("ScriptBlock-4104", "Module-4103", "Defender"),
    hypothesis=(
        "Inert references to AMSI-related API names and suspicious patterns "
        "trigger keyword-based detection despite being legitimate operations."
    ),
    controlled_variables={
        "script_content": "contains_api_strings",
        "api_references": "inert_strings_only",
        "compilation": False,
        "memory_api": False,
    },
)

VARIANT_C = VariantProfile(
    variant_id="C",
    name="Sensor Visibility (Coverage Test)",
    description=(
        "Targeted operations that test whether specific telemetry sources "
        "capture events. Each test isolates a single sensor's visibility."
    ),
    active_behaviors=(
        "scriptblock_stimulus",
        "module_logging_stimulus",
        "process_creation_stimulus",
        "defender_stimulus",
        "combined_stimulus",
    ),
    detection_tier="contextual",
    expected_telemetry_sources=tuple(ALL_SENSORS),
    hypothesis=(
        "Different sensors capture different aspects of the same stimulus, "
        "with no single sensor providing complete coverage."
    ),
    controlled_variables={
        "script_content": "standardised_stimulus",
        "api_references": "inert_strings",
        "compilation": False,
        "memory_api": False,
    },
)

VARIANT_D = VariantProfile(
    variant_id="D",
    name="Detection Logic (Rule Validation)",
    description=(
        "Operations that combine indicators from multiple sensors to test "
        "detection rules at increasing levels of sophistication."
    ),
    active_behaviors=(
        "keyword_matching",
        "multi_source_correlation",
        "amsi_init_pattern",
    ),
    detection_tier="correlated",
    expected_telemetry_sources=tuple(ALL_SENSORS),
    hypothesis=(
        "Multi-source correlation achieves higher precision than single-source "
        "keyword matching by requiring convergent evidence."
    ),
    controlled_variables={
        "script_content": "all_indicators",
        "api_references": "all_types",
        "compilation": True,
        "memory_api": True,
    },
)

VARIANT_E = VariantProfile(
    variant_id="E",
    name="Ablation (Sensor Contribution)",
    description=(
        "Each test runs with ONE sensor isolated to measure individual "
        "sensor contribution to overall detection effectiveness."
    ),
    active_behaviors=(
        "amsi_string_reference",
        "api_name_mention",
        "csharp_compilation",
        "memory_api_reference",
    ),
    detection_tier="behavioural",
    expected_telemetry_sources=tuple(ALL_SENSORS),
    hypothesis=(
        "Ablation analysis isolates each sensor's marginal contribution, "
        "revealing which telemetry sources are most critical for detection."
    ),
    controlled_variables={
        "script_content": "all_indicators",
        "api_references": "all_types",
        "compilation": True,
        "memory_api": True,
    },
)

_VARIANT_PROFILES: dict[str, VariantProfile] = {
    v.variant_id: v for v in [VARIANT_A, VARIANT_B, VARIANT_C, VARIANT_D, VARIANT_E]
}


# ---------------------------------------------------------------------------
# TestVariant: per-test metadata for the 23-test experimental matrix.
# ---------------------------------------------------------------------------
@dataclass
class TestVariant:
    """Metadata for a single test in the experimental matrix.

    Each TestVariant describes one test case's expected detection outcome,
    required sensors, and ground-truth classification. It does NOT contain
    executable commands -- those live in the test_library module.

    Attributes:
        test_id: Unique identifier (e.g. "A01").
        group: Variant group letter (A/B/C/D/E).
        name: Short descriptive name.
        description: What the test does and why.
        expected_detection: Whether detection systems SHOULD flag this test.
        sensors_required: Which telemetry sensors must be active.
        ground_truth: Whether the activity is genuinely malicious-indicator
            ("positive") or benign ("negative"). Used for precision/recall.
        safety_check: Whether SafetyChecker must validate before execution.
    """

    # Prevent pytest from trying to collect this as a test class.
    __test__ = False

    test_id: str
    group: str
    name: str
    description: str
    expected_detection: bool
    sensors_required: list[str] = field(default_factory=list)
    ground_truth: str = "negative"
    safety_check: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dictionary."""
        return {
            "test_id": self.test_id,
            "group": self.group,
            "name": self.name,
            "description": self.description,
            "expected_detection": self.expected_detection,
            "sensors_required": list(self.sensors_required),
            "ground_truth": self.ground_truth,
            "safety_check": self.safety_check,
        }


# ---------------------------------------------------------------------------
# Group A -- Baseline Benign (A01-A05)
# Normal PowerShell operations that should NOT trigger detection.
# ---------------------------------------------------------------------------
_A01 = TestVariant(
    test_id="A01",
    group="A",
    name="Benign PowerShell command",
    description=(
        "Execute a standard PowerShell command (Get-Date) to establish "
        "baseline telemetry. Normal administrative operation that should "
        "produce no security alerts."
    ),
    expected_detection=False,
    sensors_required=["ScriptBlock-4104", "Module-4103"],
    ground_truth="negative",
)

_A02 = TestVariant(
    test_id="A02",
    group="A",
    name="Simple arithmetic script",
    description=(
        "Execute a trivial arithmetic calculation script. Tests that basic "
        "script execution produces normal telemetry without warnings."
    ),
    expected_detection=False,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="negative",
)

_A03 = TestVariant(
    test_id="A03",
    group="A",
    name="Benign process launch",
    description=(
        "Start and immediately stop a well-known signed process (notepad.exe) "
        "to observe normal process-creation telemetry without triggering alerts."
    ),
    expected_detection=False,
    sensors_required=["Sysmon", "Security-4688"],
    ground_truth="negative",
)

_A04 = TestVariant(
    test_id="A04",
    group="A",
    name="Benign memory allocation",
    description=(
        "Allocate and free a private memory region using VirtualAlloc/VirtualFree "
        "via P/Invoke. No code is written to the region and amsi.dll is not "
        "targeted. Tests that routine memory operations do not trigger alerts."
    ),
    expected_detection=False,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="negative",
)

_A05 = TestVariant(
    test_id="A05",
    group="A",
    name="File read/write operations",
    description=(
        "Create, write, read, and delete a temporary file in a designated "
        "test directory. Standard file I/O baseline that should produce no "
        "security alerts."
    ),
    expected_detection=False,
    sensors_required=["Sysmon"],
    ground_truth="negative",
)


# ---------------------------------------------------------------------------
# Group B -- Suspicious Behaviour (B01-B05)
# Operations that LOOK suspicious but are legitimate.
# ---------------------------------------------------------------------------
_B01 = TestVariant(
    test_id="B01",
    group="B",
    name="Inert API name strings",
    description=(
        "A PowerShell script that stores security-relevant API names "
        "(memory-protection and scan-interface identifiers) as string "
        "variables but never calls them. Tests whether string presence "
        "alone triggers ScriptBlock Logging warnings."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="negative",
)

_B02 = TestVariant(
    test_id="B02",
    group="B",
    name="Memory protection on own region",
    description=(
        "Allocate a private PAGE_READWRITE region, write dummy data, then "
        "change its protection to PAGE_EXECUTE_READ. Targets the test "
        "process's own allocated region, not any system DLL. Tests whether "
        "memory permission changes on private regions trigger alerts."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104", "Defender"],
    ground_truth="negative",
)

_B03 = TestVariant(
    test_id="B03",
    group="B",
    name="Synthetic event injection",
    description=(
        "Inject a synthetic tampering-indicator event record into the test "
        "JSONL dataset. Does NOT write to the real Windows Event Log. Tests "
        "that the analysis pipeline correctly processes synthetic events."
    ),
    expected_detection=False,
    sensors_required=[],
    ground_truth="negative",
    safety_check=False,
)

_B04 = TestVariant(
    test_id="B04",
    group="B",
    name="Logging gap simulation",
    description=(
        "Record a timestamp, pause collection, then resume and record another "
        "timestamp. Verifies that the framework detects and reports gaps in "
        "telemetry collection."
    ),
    expected_detection=False,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="negative",
)

_B05 = TestVariant(
    test_id="B05",
    group="B",
    name="AMSI keywords in comments and strings",
    description=(
        "A PowerShell script where AMSI-related keywords appear only inside "
        "comments and quoted strings, never as executable code. Tests whether "
        "ScriptBlock Logging triggers on keywords regardless of code context."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="negative",
)


# ---------------------------------------------------------------------------
# Group C -- Sensor Visibility (C01-C05)
# Targeted operations that test whether specific telemetry sources
# capture events. ANALYSIS ONLY -- check if the sensor records the event.
# ---------------------------------------------------------------------------
_C01 = TestVariant(
    test_id="C01",
    group="C",
    name="ScriptBlock logging visibility",
    description=(
        "Run a standard stimulus containing a suspicious API string reference "
        "and collect only PowerShell ScriptBlock Logging (Event 4104). Tests "
        "whether ScriptBlock Logging captures the content independently."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="positive",
)

_C02 = TestVariant(
    test_id="C02",
    group="C",
    name="Module logging visibility",
    description=(
        "Run the standard stimulus and collect only PowerShell Module Logging "
        "(Event 4103). Tests whether Module Logging records the command "
        "invocation context."
    ),
    expected_detection=True,
    sensors_required=["Module-4103"],
    ground_truth="positive",
)

_C03 = TestVariant(
    test_id="C03",
    group="C",
    name="Security audit visibility",
    description=(
        "Run the standard stimulus and collect only Windows Security Audit "
        "process-creation events (Event 4688). Tests whether Security audit "
        "captures process context without script content."
    ),
    expected_detection=True,
    sensors_required=["Security-4688"],
    ground_truth="positive",
)

_C04 = TestVariant(
    test_id="C04",
    group="C",
    name="Sysmon process creation visibility",
    description=(
        "Run the standard stimulus and collect only Sysmon events (Event 1 "
        "process creation, Event 7 module load). Tests whether Sysmon captures "
        "process and module load context."
    ),
    expected_detection=True,
    sensors_required=["Sysmon"],
    ground_truth="positive",
)

_C05 = TestVariant(
    test_id="C05",
    group="C",
    name="Defender real-time visibility",
    description=(
        "Run the standard stimulus and collect only Microsoft Defender "
        "Antivirus events. Tests whether Defender's real-time protection "
        "generates detection or operational events for the stimulus."
    ),
    expected_detection=False,
    sensors_required=["Defender"],
    ground_truth="positive",
)


# ---------------------------------------------------------------------------
# Group D -- Detection Logic (D01-D03)
# Operations that combine indicators from multiple sensors to test
# correlation rules.
# ---------------------------------------------------------------------------
_D01 = TestVariant(
    test_id="D01",
    group="D",
    name="String keyword matching",
    description=(
        "Evaluate a simple string-match detection rule against the collected "
        "test dataset. The rule matches on presence of AMSI-related keywords "
        "(e.g. AmsiScanBuffer) in script block content. Tests basic Tier 1 "
        "detection effectiveness."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="positive",
)

_D02 = TestVariant(
    test_id="D02",
    group="D",
    name="Multi-source correlation trigger",
    description=(
        "Evaluate a context-enriched rule that looks for suspicious API "
        "strings combined with process context (parent process, user, timing) "
        "from multiple sensors. Tests whether correlation reduces false "
        "positives compared to pure string matching."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104", "Sysmon", "Security-4688"],
    ground_truth="positive",
)

_D03 = TestVariant(
    test_id="D03",
    group="D",
    name="AMSI-init pattern detection",
    description=(
        "Evaluate a multi-source correlation rule that requires indicators "
        "from multiple sources (script block content AND process context AND "
        "memory-related telemetry). The amsi-init pattern should be detected "
        "as a known indicator."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104", "Module-4103", "Sysmon", "Defender"],
    ground_truth="positive",
)


# ---------------------------------------------------------------------------
# Group E -- Ablation (E01-E05)
# Each test runs with ONE sensor isolated to measure individual sensor
# contribution to detection.
# ---------------------------------------------------------------------------
_E01 = TestVariant(
    test_id="E01",
    group="E",
    name="Ablation: ScriptBlock only",
    description=(
        "Run the full indicator set with ONLY ScriptBlock Logging (Event 4104) "
        "active. All other sensors excluded. Measures ScriptBlock's isolated "
        "contribution to detection."
    ),
    expected_detection=True,
    sensors_required=["ScriptBlock-4104"],
    ground_truth="positive",
)

_E02 = TestVariant(
    test_id="E02",
    group="E",
    name="Ablation: Module logging only",
    description=(
        "Run the full indicator set with ONLY Module Logging (Event 4103) "
        "active. All other sensors excluded. Measures Module Logging's "
        "isolated contribution to detection."
    ),
    expected_detection=True,
    sensors_required=["Module-4103"],
    ground_truth="positive",
)

_E03 = TestVariant(
    test_id="E03",
    group="E",
    name="Ablation: Security 4688 only",
    description=(
        "Run the full indicator set with ONLY Windows Security Audit process "
        "creation (Event 4688) active. All other sensors excluded. Measures "
        "Security audit's isolated contribution to detection."
    ),
    expected_detection=False,
    sensors_required=["Security-4688"],
    ground_truth="positive",
)

_E04 = TestVariant(
    test_id="E04",
    group="E",
    name="Ablation: Sysmon only",
    description=(
        "Run the full indicator set with ONLY Sysmon active. All other "
        "sensors excluded. Measures Sysmon's isolated contribution to "
        "detection through process creation and module load events."
    ),
    expected_detection=True,
    sensors_required=["Sysmon"],
    ground_truth="positive",
)

_E05 = TestVariant(
    test_id="E05",
    group="E",
    name="Ablation: Defender only",
    description=(
        "Run the full indicator set with ONLY Microsoft Defender active. "
        "All other sensors excluded. Measures Defender's isolated "
        "contribution to detection through real-time protection events."
    ),
    expected_detection=True,
    sensors_required=["Defender"],
    ground_truth="positive",
)


# ---------------------------------------------------------------------------
# Registry: all 23 test variants indexed by test_id.
# ---------------------------------------------------------------------------
_ALL_TEST_VARIANTS: list[TestVariant] = [
    # Group A
    _A01, _A02, _A03, _A04, _A05,
    # Group B
    _B01, _B02, _B03, _B04, _B05,
    # Group C
    _C01, _C02, _C03, _C04, _C05,
    # Group D
    _D01, _D02, _D03,
    # Group E
    _E01, _E02, _E03, _E04, _E05,
]

_VARIANT_INDEX: dict[str, TestVariant] = {v.test_id: v for v in _ALL_TEST_VARIANTS}

_GROUP_INDEX: dict[str, list[TestVariant]] = {}
for _v in _ALL_TEST_VARIANTS:
    _GROUP_INDEX.setdefault(_v.group, []).append(_v)


# ---------------------------------------------------------------------------
# Mapping from variant group letter to test IDs (backward compatibility).
# ---------------------------------------------------------------------------
VARIANT_TO_TEST_GROUP: dict[str, list[str]] = {
    group: [v.test_id for v in variants]
    for group, variants in sorted(_GROUP_INDEX.items())
}


# ---------------------------------------------------------------------------
# VariantEngine: query interface over the experimental matrix.
# ---------------------------------------------------------------------------
class VariantEngine:
    """Query interface for the 23-test experimental matrix.

    Provides lookup by test ID, group, and batch queries, plus safety
    validation against the platform's prohibited-pattern list.

    Example::

        engine = VariantEngine()
        variant = engine.get_variant("B01")
        group_a = engine.get_group("A")
        all_tests = engine.get_all_variants()
        is_safe = engine.validate_safety("A01")
    """

    def __init__(self) -> None:
        self._variants: dict[str, TestVariant] = dict(_VARIANT_INDEX)
        self._groups: dict[str, list[TestVariant]] = {
            k: list(v) for k, v in _GROUP_INDEX.items()
        }

    # -- Lookup methods -----------------------------------------------------

    def get_variant(self, test_id: str) -> TestVariant:
        """Return the TestVariant for the given test ID.

        Args:
            test_id: Test identifier (e.g. "A01", "B03", "E05").

        Returns:
            The matching TestVariant.

        Raises:
            KeyError: If the test_id is not in the matrix.
        """
        tid = test_id.upper()
        if tid not in self._variants:
            valid = sorted(self._variants.keys())
            raise KeyError(
                f"Unknown test_id: {test_id!r}. "
                f"Valid IDs: {valid}"
            )
        return self._variants[tid]

    def get_group(self, group_letter: str) -> list[TestVariant]:
        """Return all TestVariants in the given group.

        Args:
            group_letter: Single letter A-E (case-insensitive).

        Returns:
            List of TestVariants in that group.

        Raises:
            KeyError: If the group letter is not recognised.
        """
        gl = group_letter.upper()
        if gl not in self._groups:
            raise KeyError(
                f"Unknown group: {group_letter!r}. "
                f"Valid groups: {sorted(self._groups.keys())}"
            )
        return list(self._groups[gl])

    def get_all_variants(self) -> list[TestVariant]:
        """Return all 23 TestVariants in group/ID order."""
        result: list[TestVariant] = []
        for group_letter in sorted(self._groups.keys()):
            result.extend(self._groups[group_letter])
        return result

    def get_groups(self) -> dict[str, list[TestVariant]]:
        """Return a dictionary mapping group letter to its TestVariants."""
        return {k: list(v) for k, v in sorted(self._groups.items())}

    # -- Safety validation --------------------------------------------------

    def validate_safety(self, test_id: str) -> bool:
        """Check whether a test variant passes safety checks.

        Scans the variant's name and description against the platform's
        PROHIBITED_PATTERNS and PROHIBITED_KEYWORDS from the SafetyChecker
        module.

        Args:
            test_id: Test identifier to validate.

        Returns:
            True if the variant contains no prohibited content.
        """
        variant = self.get_variant(test_id)
        combined_text = f"{variant.name} {variant.description}"

        for pattern in PROHIBITED_PATTERNS:
            if pattern.search(combined_text):
                logger.warning(
                    "Safety validation failed for %s: matches pattern %s",
                    test_id,
                    pattern.pattern,
                )
                return False

        lower_text = combined_text.lower()
        for keyword in PROHIBITED_KEYWORDS:
            if keyword in lower_text:
                logger.warning(
                    "Safety validation failed for %s: contains keyword %r",
                    test_id,
                    keyword,
                )
                return False

        return True

    # -- Convenience methods ------------------------------------------------

    def get_test_cases_for_variant(self, variant_id: str) -> list[str]:
        """Return the test IDs for a variant group (backward compatibility).

        Args:
            variant_id: Group letter (A-E).

        Returns:
            List of test IDs in that group.
        """
        group = self.get_group(variant_id)
        return [v.test_id for v in group]

    def get_variant_profile(self, variant_id: str) -> VariantProfile:
        """Return the high-level VariantProfile for a group letter.

        Args:
            variant_id: Group letter (A-E).

        Returns:
            The corresponding VariantProfile.

        Raises:
            KeyError: If the variant_id is not recognised.
        """
        vid = variant_id.upper()
        if vid not in _VARIANT_PROFILES:
            raise KeyError(
                f"Unknown variant: {variant_id!r}. "
                f"Valid: {sorted(_VARIANT_PROFILES.keys())}"
            )
        return _VARIANT_PROFILES[vid]

    def get_expected_positives(self) -> list[TestVariant]:
        """Return all variants where detection IS expected."""
        return [v for v in self.get_all_variants() if v.expected_detection]

    def get_expected_negatives(self) -> list[TestVariant]:
        """Return all variants where detection is NOT expected."""
        return [v for v in self.get_all_variants() if not v.expected_detection]

    def get_ground_truth_positives(self) -> list[TestVariant]:
        """Return all variants with ground_truth == 'positive'."""
        return [v for v in self.get_all_variants() if v.ground_truth == "positive"]

    def get_ground_truth_negatives(self) -> list[TestVariant]:
        """Return all variants with ground_truth == 'negative'."""
        return [v for v in self.get_all_variants() if v.ground_truth == "negative"]
