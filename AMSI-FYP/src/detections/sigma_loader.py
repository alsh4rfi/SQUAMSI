"""Sigma rule loader: parses Sigma-format YAML and converts to internal DetectionRule."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from .rule import DetectionRule, RuleType, Severity, ValidationStatus

VALID_SIGMA_STATUS = {"experimental", "test", "stable", "deprecated", "unsupported"}
VALID_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}

LEVEL_TO_SEVERITY = {
    "informational": Severity.LOW,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class SigmaValidationError(Exception):
    pass


def load_sigma_file(path: str | Path) -> DetectionRule:
    path = Path(path)
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return _parse_sigma(data, source_file=str(path))


def load_sigma_directory(directory: str | Path) -> list[DetectionRule]:
    directory = Path(directory)
    rules = []
    for p in sorted(directory.glob("*.yml")):
        try:
            rules.append(load_sigma_file(p))
        except (SigmaValidationError, yaml.YAMLError, KeyError) as exc:
            rules.append(
                DetectionRule(
                    rule_id=f"error_{p.stem}",
                    title=f"Failed to load: {p.name}",
                    description=str(exc),
                    threat_behaviour="unknown",
                    validation_status=ValidationStatus.UNVALIDATED,
                )
            )
    return rules


def _parse_sigma(data: dict[str, Any], source_file: str = "") -> DetectionRule:
    _validate_required_fields(data)

    rule_id = data.get("id", data.get("title", "unknown"))
    title = data["title"]
    description = data.get("description", "")
    status = data.get("status", "experimental")
    level = data.get("level", "medium")

    if status not in VALID_SIGMA_STATUS:
        raise SigmaValidationError(f"Invalid Sigma status: {status}")
    if level not in VALID_SIGMA_LEVELS:
        raise SigmaValidationError(f"Invalid Sigma level: {level}")

    logsource = data.get("logsource", {})
    data_sources = []
    if logsource.get("product"):
        data_sources.append(logsource["product"])
    if logsource.get("service"):
        data_sources.append(logsource["service"])
    if logsource.get("category"):
        data_sources.append(logsource["category"])

    detection = data.get("detection", {})
    query = _detection_to_query_string(detection)

    tags = data.get("tags", [])
    mitre = [t for t in tags if t.startswith("attack.")]

    falsepositives = data.get("falsepositives", [])
    if isinstance(falsepositives, str):
        falsepositives = [falsepositives]

    return DetectionRule(
        rule_id=str(rule_id),
        title=title,
        description=description,
        threat_behaviour=data.get("threat_behaviour", title),
        required_data_sources=data_sources,
        detection_rationale=data.get("detection_rationale", description),
        query=query,
        rule_type=RuleType.SIGMA,
        expected_matches=data.get("expected_matches", []),
        known_limitations=data.get("known_limitations", []),
        false_positive_notes=falsepositives,
        validation_status=ValidationStatus.UNVALIDATED,
        version=data.get("version", "1.0.0"),
        severity=LEVEL_TO_SEVERITY.get(level, Severity.MEDIUM),
        tags=tags,
        mitre_attack=mitre,
        investigation_guidance=data.get("investigation_guidance", ""),
        recommended_response=data.get("recommended_response", ""),
        known_blind_spots=data.get("known_blind_spots", []),
    )


def _validate_required_fields(data: dict[str, Any]) -> None:
    required = ["title", "logsource", "detection"]
    missing = [f for f in required if f not in data]
    if missing:
        raise SigmaValidationError(f"Missing required Sigma fields: {missing}")

    logsource = data["logsource"]
    if not isinstance(logsource, dict):
        raise SigmaValidationError("logsource must be a mapping")
    if "product" not in logsource and "category" not in logsource:
        raise SigmaValidationError("logsource must specify at least 'product' or 'category'")

    detection = data["detection"]
    if not isinstance(detection, dict):
        raise SigmaValidationError("detection must be a mapping")
    if "condition" not in detection:
        raise SigmaValidationError("detection must include a 'condition' field")


def _detection_to_query_string(detection: dict[str, Any]) -> str:
    parts = []
    condition = detection.get("condition", "")
    parts.append(f"condition: {condition}")

    for key, value in detection.items():
        if key == "condition":
            continue
        if isinstance(value, dict):
            for field_name, match in value.items():
                if isinstance(match, list):
                    match_str = " OR ".join(str(m) for m in match)
                    parts.append(f"{key}.{field_name}: ({match_str})")
                else:
                    parts.append(f"{key}.{field_name}: {match}")
        elif isinstance(value, list):
            parts.append(f"{key}: ({' OR '.join(str(v) for v in value)})")
        else:
            parts.append(f"{key}: {value}")

    return "\n".join(parts)
