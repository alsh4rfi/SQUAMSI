"""Tests for the experimental variant engine and test library."""

from __future__ import annotations

import pytest

from src.experiments.variants import (
    ALL_SENSORS,
    VARIANT_A,
    VARIANT_B,
    VARIANT_C,
    VARIANT_D,
    VARIANT_E,
    VARIANT_TO_TEST_GROUP,
    TestVariant,
    VariantProfile,
)
from src.experiments.test_library import (
    TestCase,
    get_all_tests,
    group_a_baseline,
    group_b_suspicious,
    group_c_comparison,
    group_d_detection,
    group_e_ablation,
)
from src.experiments.variant_engine import VariantEngine


class TestVariantProfiles:
    def test_all_five_groups_defined(self):
        profiles = [VARIANT_A, VARIANT_B, VARIANT_C, VARIANT_D, VARIANT_E]
        ids = {p.variant_id for p in profiles}
        assert ids == {"A", "B", "C", "D", "E"}

    def test_profiles_are_frozen(self):
        with pytest.raises(AttributeError):
            VARIANT_A.variant_id = "X"

    @pytest.mark.parametrize("profile", [VARIANT_A, VARIANT_B, VARIANT_C, VARIANT_D, VARIANT_E])
    def test_profile_has_required_fields(self, profile: VariantProfile):
        assert profile.variant_id
        assert profile.name
        assert profile.description
        assert len(profile.active_behaviors) > 0
        assert profile.detection_tier in ("basic", "contextual", "correlated", "behavioural")
        assert len(profile.expected_telemetry_sources) > 0
        assert profile.hypothesis

    def test_variant_a_is_benign_baseline(self):
        assert VARIANT_A.variant_id == "A"
        assert "benign" in VARIANT_A.name.lower() or "baseline" in VARIANT_A.name.lower()
        assert VARIANT_A.controlled_variables.get("memory_api") is False

    def test_variant_b_tests_specificity(self):
        assert VARIANT_B.variant_id == "B"
        assert "suspicious" in VARIANT_B.name.lower() or "specificity" in VARIANT_B.name.lower()

    def test_variant_to_dict_roundtrip(self):
        d = VARIANT_A.to_dict()
        assert d["variant_id"] == "A"
        assert isinstance(d["active_behaviors"], list)
        assert isinstance(d["expected_telemetry_sources"], list)
        assert isinstance(d["controlled_variables"], dict)

    def test_behavior_count(self):
        assert VARIANT_A.behavior_count == len(VARIANT_A.active_behaviors)

    def test_has_behavior(self):
        first = VARIANT_A.active_behaviors[0]
        assert VARIANT_A.has_behavior(first) is True
        assert VARIANT_A.has_behavior("nonexistent_behavior") is False


class TestVariantToTestGroupMapping:
    def test_all_five_groups_present(self):
        assert set(VARIANT_TO_TEST_GROUP.keys()) == {"A", "B", "C", "D", "E"}

    def test_group_a_has_five_tests(self):
        assert VARIANT_TO_TEST_GROUP["A"] == ["A01", "A02", "A03", "A04", "A05"]

    def test_group_b_has_five_tests(self):
        assert VARIANT_TO_TEST_GROUP["B"] == ["B01", "B02", "B03", "B04", "B05"]

    def test_group_c_has_five_tests(self):
        assert VARIANT_TO_TEST_GROUP["C"] == ["C01", "C02", "C03", "C04", "C05"]

    def test_group_d_has_three_tests(self):
        assert VARIANT_TO_TEST_GROUP["D"] == ["D01", "D02", "D03"]

    def test_group_e_has_five_tests(self):
        assert VARIANT_TO_TEST_GROUP["E"] == ["E01", "E02", "E03", "E04", "E05"]

    def test_total_test_count_is_23(self):
        total = sum(len(v) for v in VARIANT_TO_TEST_GROUP.values())
        assert total == 23

    def test_all_test_ids_unique(self):
        all_ids = [tid for group in VARIANT_TO_TEST_GROUP.values() for tid in group]
        assert len(all_ids) == len(set(all_ids))


class TestSensorList:
    def test_five_sensors(self):
        assert len(ALL_SENSORS) == 5

    def test_expected_sensors_present(self):
        expected = {"ScriptBlock-4104", "Module-4103", "Security-4688", "Sysmon", "Defender"}
        assert set(ALL_SENSORS) == expected


class TestTestLibrary:
    def test_total_23_tests(self):
        assert len(get_all_tests()) == 23

    def test_group_a_count(self):
        assert len(group_a_baseline()) == 5

    def test_group_b_count(self):
        assert len(group_b_suspicious()) == 5

    def test_group_c_count(self):
        assert len(group_c_comparison()) == 5

    def test_group_d_count(self):
        assert len(group_d_detection()) == 3

    def test_group_e_count(self):
        assert len(group_e_ablation()) == 5

    def test_all_test_ids_start_with_group_letter(self):
        for tc in group_a_baseline():
            assert tc.test_id.startswith("A")
        for tc in group_b_suspicious():
            assert tc.test_id.startswith("B")
        for tc in group_c_comparison():
            assert tc.test_id.startswith("C")
        for tc in group_d_detection():
            assert tc.test_id.startswith("D")
        for tc in group_e_ablation():
            assert tc.test_id.startswith("E")

    def test_all_tests_have_name(self):
        for tc in get_all_tests():
            assert tc.name, f"{tc.test_id} has no name"

    def test_no_duplicate_test_ids(self):
        ids = [tc.test_id for tc in get_all_tests()]
        assert len(ids) == len(set(ids))


class TestVariantEngine:
    @pytest.fixture()
    def base_test(self):
        return group_a_baseline()[0]

    def test_engine_instantiation(self):
        engine = VariantEngine()
        assert engine is not None

    def test_generate_variants_returns_list(self, base_test):
        engine = VariantEngine()
        variants = engine.generate_variants(base_test)
        assert isinstance(variants, list)
        assert len(variants) > 0

    def test_summary_has_expected_keys(self, base_test):
        engine = VariantEngine()
        engine.generate_variants(base_test)
        summary = engine.get_summary()
        assert isinstance(summary, dict)

    def test_generate_matrix(self):
        engine = VariantEngine()
        all_tests = get_all_tests()
        matrix = engine.generate_matrix(all_tests)
        assert isinstance(matrix, list)
