"""Unit tests for the experimental variant engine.

Tests variant definitions, group retrieval, and safety validation
for all 23 test cases in the experimental matrix.
"""

import sys
from pathlib import Path

import pytest

# Ensure src/ is on the path so we can import the modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from experiments.variants import (
    ALL_SENSORS,
    TestVariant,
    VariantEngine,
    VariantProfile,
    VARIANT_A,
    VARIANT_B,
    VARIANT_C,
    VARIANT_D,
    VARIANT_E,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def engine():
    return VariantEngine()


# ---------------------------------------------------------------------------
# TestVariant dataclass
# ---------------------------------------------------------------------------

class TestTestVariantDataclass:
    """Tests for the TestVariant dataclass itself."""

    def test_create_variant(self):
        v = TestVariant(
            test_id="X01",
            group="X",
            name="Test variant",
            description="A test.",
            expected_detection=False,
            sensors_required=["ScriptBlock-4104"],
            ground_truth="negative",
            safety_check=True,
        )
        assert v.test_id == "X01"
        assert v.group == "X"
        assert v.expected_detection is False
        assert v.ground_truth == "negative"
        assert v.safety_check is True

    def test_to_dict(self):
        v = TestVariant(
            test_id="X01",
            group="X",
            name="Test",
            description="Desc.",
            expected_detection=True,
            sensors_required=["Sysmon"],
            ground_truth="positive",
        )
        d = v.to_dict()
        assert d["test_id"] == "X01"
        assert d["expected_detection"] is True
        assert d["sensors_required"] == ["Sysmon"]
        assert d["ground_truth"] == "positive"

    def test_default_safety_check(self):
        v = TestVariant(
            test_id="X01",
            group="X",
            name="Test",
            description="Desc.",
            expected_detection=False,
        )
        assert v.safety_check is True


# ---------------------------------------------------------------------------
# Variant counts and structure
# ---------------------------------------------------------------------------

class TestVariantMatrix:
    """Tests for the full 23-test experimental matrix."""

    def test_total_variant_count(self, engine):
        """The matrix must contain exactly 23 test variants."""
        all_variants = engine.get_all_variants()
        assert len(all_variants) == 23

    def test_group_counts(self, engine):
        """Groups A-E must have 5, 5, 5, 3, 5 variants respectively."""
        groups = engine.get_groups()
        assert len(groups["A"]) == 5
        assert len(groups["B"]) == 5
        assert len(groups["C"]) == 5
        assert len(groups["D"]) == 3
        assert len(groups["E"]) == 5

    def test_five_groups_exist(self, engine):
        groups = engine.get_groups()
        assert sorted(groups.keys()) == ["A", "B", "C", "D", "E"]

    def test_all_test_ids_unique(self, engine):
        ids = [v.test_id for v in engine.get_all_variants()]
        assert len(ids) == len(set(ids))

    def test_all_groups_match_test_id_prefix(self, engine):
        for v in engine.get_all_variants():
            assert v.test_id.startswith(v.group), (
                f"Test {v.test_id} should start with group letter {v.group}"
            )


# ---------------------------------------------------------------------------
# Group A -- Baseline Benign
# ---------------------------------------------------------------------------

class TestGroupA:
    """Group A tests should all be benign with no expected detection."""

    def test_all_negative_ground_truth(self, engine):
        for v in engine.get_group("A"):
            assert v.ground_truth == "negative", f"{v.test_id} should be negative"

    def test_no_expected_detection(self, engine):
        for v in engine.get_group("A"):
            assert v.expected_detection is False, f"{v.test_id} should not trigger"

    def test_all_have_sensors(self, engine):
        for v in engine.get_group("A"):
            assert len(v.sensors_required) > 0, f"{v.test_id} needs sensors"


# ---------------------------------------------------------------------------
# Group B -- Suspicious Behaviour
# ---------------------------------------------------------------------------

class TestGroupB:
    """Group B tests look suspicious but are legitimate."""

    def test_all_negative_ground_truth(self, engine):
        for v in engine.get_group("B"):
            assert v.ground_truth == "negative", (
                f"{v.test_id} should be negative (legitimate activity)"
            )

    def test_some_expect_detection(self, engine):
        """At least some B tests should trigger detection (false positives)."""
        expected = [v for v in engine.get_group("B") if v.expected_detection]
        assert len(expected) >= 2


# ---------------------------------------------------------------------------
# Group C -- Sensor Visibility
# ---------------------------------------------------------------------------

class TestGroupC:
    """Group C tests each isolate a specific sensor."""

    def test_positive_ground_truth(self, engine):
        for v in engine.get_group("C"):
            assert v.ground_truth == "positive", f"{v.test_id} should be positive"

    def test_each_has_specific_sensor(self, engine):
        """Each C test should require at least one sensor."""
        for v in engine.get_group("C"):
            assert len(v.sensors_required) >= 1, (
                f"{v.test_id} must specify required sensors"
            )


# ---------------------------------------------------------------------------
# Group D -- Detection Logic
# ---------------------------------------------------------------------------

class TestGroupD:
    """Group D tests validate detection rules at increasing sophistication."""

    def test_all_expected_detection(self, engine):
        for v in engine.get_group("D"):
            assert v.expected_detection is True, (
                f"{v.test_id} should expect detection"
            )

    def test_all_positive_ground_truth(self, engine):
        for v in engine.get_group("D"):
            assert v.ground_truth == "positive", f"{v.test_id} should be positive"


# ---------------------------------------------------------------------------
# Group E -- Ablation
# ---------------------------------------------------------------------------

class TestGroupE:
    """Group E tests isolate individual sensors."""

    def test_each_uses_single_sensor(self, engine):
        """Each E test should use exactly one sensor for isolation."""
        for v in engine.get_group("E"):
            assert len(v.sensors_required) == 1, (
                f"{v.test_id} should have exactly one sensor, got "
                f"{v.sensors_required}"
            )

    def test_all_positive_ground_truth(self, engine):
        for v in engine.get_group("E"):
            assert v.ground_truth == "positive", f"{v.test_id} should be positive"

    def test_covers_all_sensors(self, engine):
        """Group E should collectively cover all five sensor types."""
        sensors_used = set()
        for v in engine.get_group("E"):
            sensors_used.update(v.sensors_required)
        assert sensors_used == set(ALL_SENSORS), (
            f"E-group should cover all sensors. Missing: "
            f"{set(ALL_SENSORS) - sensors_used}"
        )


# ---------------------------------------------------------------------------
# VariantEngine lookup methods
# ---------------------------------------------------------------------------

class TestVariantEngineLookup:
    """Tests for VariantEngine query methods."""

    def test_get_variant_valid(self, engine):
        v = engine.get_variant("A01")
        assert v.test_id == "A01"
        assert v.group == "A"

    def test_get_variant_case_insensitive(self, engine):
        v = engine.get_variant("a01")
        assert v.test_id == "A01"

    def test_get_variant_invalid_raises(self, engine):
        with pytest.raises(KeyError, match="Unknown test_id"):
            engine.get_variant("Z99")

    def test_get_group_valid(self, engine):
        group_a = engine.get_group("A")
        assert len(group_a) == 5
        assert all(v.group == "A" for v in group_a)

    def test_get_group_case_insensitive(self, engine):
        group_b = engine.get_group("b")
        assert len(group_b) == 5

    def test_get_group_invalid_raises(self, engine):
        with pytest.raises(KeyError, match="Unknown group"):
            engine.get_group("Z")

    def test_get_all_variants_ordered(self, engine):
        """Variants should be returned in group order (A, B, C, D, E)."""
        all_v = engine.get_all_variants()
        groups_order = [v.group for v in all_v]
        # Groups should be non-decreasing.
        for i in range(len(groups_order) - 1):
            assert groups_order[i] <= groups_order[i + 1]

    def test_get_groups_returns_copy(self, engine):
        """get_groups should return a new dict each time."""
        g1 = engine.get_groups()
        g2 = engine.get_groups()
        assert g1 is not g2

    def test_get_test_cases_for_variant(self, engine):
        ids = engine.get_test_cases_for_variant("A")
        assert ids == ["A01", "A02", "A03", "A04", "A05"]

    def test_get_variant_profile(self, engine):
        profile = engine.get_variant_profile("A")
        assert isinstance(profile, VariantProfile)
        assert profile.variant_id == "A"


# ---------------------------------------------------------------------------
# Safety validation
# ---------------------------------------------------------------------------

class TestSafetyValidation:
    """Tests for VariantEngine.validate_safety()."""

    def test_all_variants_pass_safety(self, engine):
        """Every defined variant should pass the safety check.

        None of the 23 test descriptions should contain prohibited
        patterns or keywords.
        """
        for v in engine.get_all_variants():
            result = engine.validate_safety(v.test_id)
            assert result is True, (
                f"Variant {v.test_id} failed safety validation"
            )

    def test_safety_check_invalid_id_raises(self, engine):
        with pytest.raises(KeyError):
            engine.validate_safety("Z99")


# ---------------------------------------------------------------------------
# Convenience methods
# ---------------------------------------------------------------------------

class TestConvenienceMethods:
    """Tests for expected_positives/negatives and ground_truth queries."""

    def test_expected_positives(self, engine):
        positives = engine.get_expected_positives()
        assert all(v.expected_detection for v in positives)
        assert len(positives) > 0

    def test_expected_negatives(self, engine):
        negatives = engine.get_expected_negatives()
        assert all(not v.expected_detection for v in negatives)
        assert len(negatives) > 0

    def test_ground_truth_positives(self, engine):
        gt_pos = engine.get_ground_truth_positives()
        assert all(v.ground_truth == "positive" for v in gt_pos)

    def test_ground_truth_negatives(self, engine):
        gt_neg = engine.get_ground_truth_negatives()
        assert all(v.ground_truth == "negative" for v in gt_neg)

    def test_expected_and_ground_truth_cover_all(self, engine):
        """Expected positives + negatives must equal total count."""
        pos = engine.get_expected_positives()
        neg = engine.get_expected_negatives()
        assert len(pos) + len(neg) == 23


# ---------------------------------------------------------------------------
# VariantProfile backward compatibility
# ---------------------------------------------------------------------------

class TestVariantProfileCompat:
    """Ensure the high-level VariantProfile constants still work."""

    def test_variant_a_exists(self):
        assert VARIANT_A.variant_id == "A"

    def test_variant_profiles_have_all_groups(self):
        profiles = [VARIANT_A, VARIANT_B, VARIANT_C, VARIANT_D, VARIANT_E]
        ids = {p.variant_id for p in profiles}
        assert ids == {"A", "B", "C", "D", "E"}

    def test_variant_profile_to_dict(self):
        d = VARIANT_A.to_dict()
        assert "variant_id" in d
        assert "hypothesis" in d
