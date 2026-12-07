"""Experimental Variant Engine — generates test-case variants across 5 profiles.

Each profile modifies a base test case along a specific dimension relevant
to AMSI bypass detection research:

1. STRING_VARIANT:   Alters suspicious keyword encoding/casing/concatenation
2. TIMING_VARIANT:   Introduces delay/sequencing changes
3. CONTEXT_VARIANT:  Wraps payloads in different execution contexts
4. ENCODING_VARIANT: Applies encoding transformations (base64, hex, etc.)
5. EVASION_VARIANT:  Simulates evasion-pattern indicators (string splitting,
                     variable indirection) WITHOUT disabling any security controls
"""

from __future__ import annotations

import enum
import hashlib
import itertools
import json
from dataclasses import dataclass, field
from typing import Any

from .test_case import TestCase, TestCategory, SafetyClassification


class VariantProfile(str, enum.Enum):
    STRING_VARIANT = "string_variant"
    TIMING_VARIANT = "timing_variant"
    CONTEXT_VARIANT = "context_variant"
    ENCODING_VARIANT = "encoding_variant"
    EVASION_VARIANT = "evasion_variant"


@dataclass
class VariantSpec:
    profile: VariantProfile
    transform_id: str
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.value,
            "transform_id": self.transform_id,
            "description": self.description,
            "parameters": self.parameters,
        }


@dataclass
class TestVariant:
    base_test_id: str
    variant_id: str
    variant_spec: VariantSpec
    test_case: TestCase
    provenance_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_test_id": self.base_test_id,
            "variant_id": self.variant_id,
            "variant_spec": self.variant_spec.to_dict(),
            "test_case": self.test_case.to_dict(),
            "provenance_hash": self.provenance_hash,
        }


STRING_TRANSFORMS: list[VariantSpec] = [
    VariantSpec(
        profile=VariantProfile.STRING_VARIANT,
        transform_id="str_upper",
        description="Convert suspicious keywords to uppercase",
        parameters={"case": "upper"},
    ),
    VariantSpec(
        profile=VariantProfile.STRING_VARIANT,
        transform_id="str_mixed_case",
        description="Apply mixed case to suspicious keywords (e.g., aMsIsCaNbUfFeR)",
        parameters={"case": "mixed"},
    ),
    VariantSpec(
        profile=VariantProfile.STRING_VARIANT,
        transform_id="str_concat",
        description="Split suspicious keywords with string concatenation",
        parameters={"method": "concat"},
    ),
]

TIMING_TRANSFORMS: list[VariantSpec] = [
    VariantSpec(
        profile=VariantProfile.TIMING_VARIANT,
        transform_id="timing_delay_1s",
        description="Insert 1-second delay before suspicious operation",
        parameters={"delay_ms": 1000, "position": "before"},
    ),
    VariantSpec(
        profile=VariantProfile.TIMING_VARIANT,
        transform_id="timing_delay_5s",
        description="Insert 5-second delay between setup and execution",
        parameters={"delay_ms": 5000, "position": "between"},
    ),
    VariantSpec(
        profile=VariantProfile.TIMING_VARIANT,
        transform_id="timing_rapid",
        description="Execute with no delay (rapid fire)",
        parameters={"delay_ms": 0, "position": "none"},
    ),
]

CONTEXT_TRANSFORMS: list[VariantSpec] = [
    VariantSpec(
        profile=VariantProfile.CONTEXT_VARIANT,
        transform_id="ctx_scriptblock",
        description="Wrap in explicit ScriptBlock",
        parameters={"wrapper": "scriptblock"},
    ),
    VariantSpec(
        profile=VariantProfile.CONTEXT_VARIANT,
        transform_id="ctx_function",
        description="Wrap in named function definition",
        parameters={"wrapper": "function"},
    ),
    VariantSpec(
        profile=VariantProfile.CONTEXT_VARIANT,
        transform_id="ctx_module",
        description="Embed in module-scoped script",
        parameters={"wrapper": "module"},
    ),
]

ENCODING_TRANSFORMS: list[VariantSpec] = [
    VariantSpec(
        profile=VariantProfile.ENCODING_VARIANT,
        transform_id="enc_base64",
        description="Base64-encode the command string (PowerShell -EncodedCommand)",
        parameters={"encoding": "base64"},
    ),
    VariantSpec(
        profile=VariantProfile.ENCODING_VARIANT,
        transform_id="enc_hex",
        description="Hex-encode suspicious strings with runtime decode",
        parameters={"encoding": "hex"},
    ),
]

EVASION_TRANSFORMS: list[VariantSpec] = [
    VariantSpec(
        profile=VariantProfile.EVASION_VARIANT,
        transform_id="evade_var_indirection",
        description="Store suspicious string in variable before use",
        parameters={"technique": "variable_indirection"},
    ),
    VariantSpec(
        profile=VariantProfile.EVASION_VARIANT,
        transform_id="evade_format_string",
        description="Construct suspicious string via -f format operator",
        parameters={"technique": "format_string"},
    ),
    VariantSpec(
        profile=VariantProfile.EVASION_VARIANT,
        transform_id="evade_replace",
        description="Build keyword via string replacement of decoy tokens",
        parameters={"technique": "string_replace"},
    ),
]

ALL_TRANSFORMS: dict[VariantProfile, list[VariantSpec]] = {
    VariantProfile.STRING_VARIANT: STRING_TRANSFORMS,
    VariantProfile.TIMING_VARIANT: TIMING_TRANSFORMS,
    VariantProfile.CONTEXT_VARIANT: CONTEXT_TRANSFORMS,
    VariantProfile.ENCODING_VARIANT: ENCODING_TRANSFORMS,
    VariantProfile.EVASION_VARIANT: EVASION_TRANSFORMS,
}

SUSPICIOUS_KEYWORDS = [
    "AmsiScanBuffer",
    "VirtualProtect",
    "GetProcAddress",
    "Marshal",
    "WriteProcessMemory",
]


class VariantEngine:
    """Generates test variants from base test cases using the 5 variant profiles."""

    def __init__(self) -> None:
        self._generated: list[TestVariant] = []

    @property
    def generated_variants(self) -> list[TestVariant]:
        return list(self._generated)

    def generate_variants(
        self,
        base_test: TestCase,
        profiles: list[VariantProfile] | None = None,
    ) -> list[TestVariant]:
        if profiles is None:
            profiles = list(VariantProfile)

        variants: list[TestVariant] = []
        for profile in profiles:
            transforms = ALL_TRANSFORMS.get(profile, [])
            for spec in transforms:
                variant = self._apply_transform(base_test, spec)
                if variant:
                    variants.append(variant)

        self._generated.extend(variants)
        return variants

    def generate_matrix(
        self,
        base_tests: list[TestCase],
        profiles: list[VariantProfile] | None = None,
    ) -> list[TestVariant]:
        all_variants: list[TestVariant] = []
        for tc in base_tests:
            all_variants.extend(self.generate_variants(tc, profiles))
        return all_variants

    def _apply_transform(self, base: TestCase, spec: VariantSpec) -> TestVariant | None:
        if not base.command:
            return None

        variant_id = f"{base.test_id}_{spec.transform_id}"
        transformed_command = self._transform_command(base.command, spec)
        transformed_name = f"{base.name} [{spec.description}]"

        variant_tc = TestCase(
            test_id=variant_id,
            name=transformed_name,
            description=f"Variant of {base.test_id}: {spec.description}",
            hypothesis=f"Testing whether {spec.description} affects detection of {base.hypothesis}",
            expected_telemetry=list(base.expected_telemetry),
            required_sensors=list(base.required_sensors),
            test_category=base.test_category,
            safety_classification=base.safety_classification,
            prerequisites=list(base.prerequisites),
            timeout_seconds=base.timeout_seconds + spec.parameters.get("delay_ms", 0) // 1000,
            cleanup_procedure=base.cleanup_procedure,
            expected_result=base.expected_result,
            command=transformed_command,
            command_type=base.command_type,
            telemetry_sources=list(base.telemetry_sources),
            tags=list(base.tags) + [spec.profile.value, spec.transform_id],
        )

        provenance = hashlib.sha256(
            json.dumps({
                "base_test_id": base.test_id,
                "transform_id": spec.transform_id,
                "command": transformed_command,
            }, sort_keys=True).encode()
        ).hexdigest()[:16]

        return TestVariant(
            base_test_id=base.test_id,
            variant_id=variant_id,
            variant_spec=spec,
            test_case=variant_tc,
            provenance_hash=provenance,
        )

    def _transform_command(self, command: str, spec: VariantSpec) -> str:
        if spec.profile == VariantProfile.STRING_VARIANT:
            return self._apply_string_transform(command, spec)
        elif spec.profile == VariantProfile.TIMING_VARIANT:
            return self._apply_timing_transform(command, spec)
        elif spec.profile == VariantProfile.CONTEXT_VARIANT:
            return self._apply_context_transform(command, spec)
        elif spec.profile == VariantProfile.ENCODING_VARIANT:
            return self._apply_encoding_transform(command, spec)
        elif spec.profile == VariantProfile.EVASION_VARIANT:
            return self._apply_evasion_transform(command, spec)
        return command

    def _apply_string_transform(self, command: str, spec: VariantSpec) -> str:
        case_mode = spec.parameters.get("case", "")
        method = spec.parameters.get("method", "")

        result = command
        for kw in SUSPICIOUS_KEYWORDS:
            if kw.lower() not in result.lower():
                continue
            if case_mode == "upper":
                result = _replace_insensitive(result, kw, kw.upper())
            elif case_mode == "mixed":
                mixed = "".join(
                    c.upper() if i % 2 else c.lower()
                    for i, c in enumerate(kw)
                )
                result = _replace_insensitive(result, kw, mixed)
            elif method == "concat":
                mid = len(kw) // 2
                concat_form = f"('{kw[:mid]}' + '{kw[mid:]}')"
                result = _replace_insensitive(result, kw, concat_form)

        return result

    def _apply_timing_transform(self, command: str, spec: VariantSpec) -> str:
        delay_ms = spec.parameters.get("delay_ms", 0)
        position = spec.parameters.get("position", "before")

        if delay_ms <= 0:
            return command

        sleep_cmd = f"Start-Sleep -Milliseconds {delay_ms}"
        if position == "before":
            return f"{sleep_cmd}; {command}"
        elif position == "between":
            lines = command.split(";")
            if len(lines) >= 2:
                mid = len(lines) // 2
                before = "; ".join(lines[:mid])
                after = "; ".join(lines[mid:])
                return f"{before}; {sleep_cmd}; {after}"
            return f"{sleep_cmd}; {command}"
        return f"{command}; {sleep_cmd}"

    def _apply_context_transform(self, command: str, spec: VariantSpec) -> str:
        wrapper = spec.parameters.get("wrapper", "scriptblock")
        if wrapper == "scriptblock":
            return f"& {{ {command} }}"
        elif wrapper == "function":
            return f"function Invoke-TestVariant {{ {command} }}; Invoke-TestVariant"
        elif wrapper == "module":
            return f"$m = New-Module -ScriptBlock {{ {command} }}; Remove-Module $m -ErrorAction SilentlyContinue"
        return command

    def _apply_encoding_transform(self, command: str, spec: VariantSpec) -> str:
        encoding = spec.parameters.get("encoding", "base64")
        if encoding == "base64":
            import base64
            encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
            return f"powershell.exe -NoProfile -EncodedCommand {encoded}"
        elif encoding == "hex":
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in command:
                    hex_str = kw.encode().hex()
                    decode_expr = f"[System.Text.Encoding]::UTF8.GetString([byte[]]@({','.join(f'0x{hex_str[i:i+2]}' for i in range(0, len(hex_str), 2))}))"
                    command = command.replace(kw, f"$({decode_expr})")
            return command
        return command

    def _apply_evasion_transform(self, command: str, spec: VariantSpec) -> str:
        technique = spec.parameters.get("technique", "")

        result = command
        var_idx = 0
        for kw in SUSPICIOUS_KEYWORDS:
            if kw not in result:
                continue

            if technique == "variable_indirection":
                var_name = f"$v{var_idx}"
                result = f"{var_name} = '{kw}'; " + result.replace(kw, var_name)
            elif technique == "format_string":
                mid = len(kw) // 2
                result = result.replace(kw, f"$('{{{0}}}{{{1}}}' -f '{kw[:mid]}','{kw[mid:]}')")
            elif technique == "string_replace":
                decoy = kw[:3] + "XXX" + kw[3:]
                result = result.replace(kw, f"$('{decoy}'.Replace('XXX',''))")
            var_idx += 1

        return result

    def get_summary(self) -> dict[str, Any]:
        by_profile: dict[str, int] = {}
        by_base: dict[str, int] = {}
        for v in self._generated:
            p = v.variant_spec.profile.value
            by_profile[p] = by_profile.get(p, 0) + 1
            by_base[v.base_test_id] = by_base.get(v.base_test_id, 0) + 1
        return {
            "total_variants": len(self._generated),
            "by_profile": by_profile,
            "by_base_test": by_base,
        }


def _replace_insensitive(text: str, old: str, new: str) -> str:
    import re
    return re.sub(re.escape(old), new, text, flags=re.IGNORECASE)
