"""Detection rule data model."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class RuleType(str, enum.Enum):
    SIGMA = "sigma"
    KQL = "kql"
    POWERSHELL = "powershell"
    PYTHON = "python"


class ValidationStatus(str, enum.Enum):
    VALIDATED = "validated"
    PARTIALLY_VALIDATED = "partially_validated"
    UNVALIDATED = "unvalidated"


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class DetectionRule:
    rule_id: str
    title: str
    description: str
    threat_behaviour: str
    required_data_sources: list[str] = field(default_factory=list)
    detection_rationale: str = ""
    query: str = ""
    rule_type: RuleType = RuleType.SIGMA
    expected_matches: list[str] = field(default_factory=list)
    known_limitations: list[str] = field(default_factory=list)
    false_positive_notes: list[str] = field(default_factory=list)
    validation_status: ValidationStatus = ValidationStatus.UNVALIDATED
    version: str = "1.0.0"
    severity: Severity = Severity.MEDIUM
    tags: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    investigation_guidance: str = ""
    recommended_response: str = ""
    known_blind_spots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "threat_behaviour": self.threat_behaviour,
            "required_data_sources": list(self.required_data_sources),
            "detection_rationale": self.detection_rationale,
            "query": self.query,
            "rule_type": self.rule_type.value,
            "expected_matches": list(self.expected_matches),
            "known_limitations": list(self.known_limitations),
            "false_positive_notes": list(self.false_positive_notes),
            "validation_status": self.validation_status.value,
            "version": self.version,
            "severity": self.severity.value,
            "tags": list(self.tags),
            "mitre_attack": list(self.mitre_attack),
            "investigation_guidance": self.investigation_guidance,
            "recommended_response": self.recommended_response,
            "known_blind_spots": list(self.known_blind_spots),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DetectionRule:
        data = dict(data)
        if "rule_type" in data and isinstance(data["rule_type"], str):
            data["rule_type"] = RuleType(data["rule_type"])
        if "validation_status" in data and isinstance(data["validation_status"], str):
            data["validation_status"] = ValidationStatus(data["validation_status"])
        if "severity" in data and isinstance(data["severity"], str):
            data["severity"] = Severity(data["severity"])
        return cls(**data)


@dataclass
class RuleMatch:
    rule_id: str
    event_id: str
    matched_fields: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    evidence_summary: str = ""
    timestamp: str = ""
