"""Test case data model for the experiment framework."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class TestCategory(str, enum.Enum):
    GROUP_A_BASELINE = "group_a_baseline"
    GROUP_B_SUSPICIOUS = "group_b_suspicious"
    GROUP_C_COMPARISON = "group_c_comparison"
    GROUP_D_DETECTION = "group_d_detection"
    GROUP_E_ABLATION = "group_e_ablation"


class SafetyClassification(str, enum.Enum):
    BENIGN = "benign"
    SIMULATION = "simulation"
    SYNTHETIC = "synthetic"


class TestStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    INDETERMINATE = "indeterminate"
    SKIPPED = "skipped"


@dataclass
class TestCase:
    test_id: str
    name: str
    description: str
    hypothesis: str
    expected_telemetry: list[str] = field(default_factory=list)
    required_sensors: list[str] = field(default_factory=list)
    test_category: TestCategory = TestCategory.GROUP_A_BASELINE
    safety_classification: SafetyClassification = SafetyClassification.BENIGN
    prerequisites: list[str] = field(default_factory=list)
    timeout_seconds: int = 60
    cleanup_procedure: str = ""
    expected_result: str = ""
    evidence_files: list[str] = field(default_factory=list)
    actual_result: str = ""
    status: TestStatus = TestStatus.PENDING
    command: str = ""
    command_type: str = "powershell"
    telemetry_sources: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "name": self.name,
            "description": self.description,
            "hypothesis": self.hypothesis,
            "expected_telemetry": self.expected_telemetry,
            "required_sensors": list(self.required_sensors),
            "test_category": self.test_category.value,
            "safety_classification": self.safety_classification.value,
            "prerequisites": list(self.prerequisites),
            "timeout_seconds": self.timeout_seconds,
            "cleanup_procedure": self.cleanup_procedure,
            "expected_result": self.expected_result,
            "evidence_files": list(self.evidence_files),
            "actual_result": self.actual_result,
            "status": self.status.value,
            "command": self.command,
            "command_type": self.command_type,
            "telemetry_sources": list(self.telemetry_sources),
            "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TestCase:
        data = dict(data)
        if "test_category" in data and isinstance(data["test_category"], str):
            data["test_category"] = TestCategory(data["test_category"])
        if "safety_classification" in data and isinstance(data["safety_classification"], str):
            data["safety_classification"] = SafetyClassification(data["safety_classification"])
        if "status" in data and isinstance(data["status"], str):
            data["status"] = TestStatus(data["status"])
        return cls(**data)


@dataclass
class TestResult:
    test_id: str
    run_id: str
    status: TestStatus
    actual_result: str
    start_time: datetime
    end_time: datetime
    evidence_files: list[str] = field(default_factory=list)
    events_collected: int = 0
    errors: list[str] = field(default_factory=list)
    environment_hash: str = ""
    test_version: str = "1.0.0"
    rule_version: str = ""
    sensor_availability: dict[str, bool] = field(default_factory=dict)
    deviations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "run_id": self.run_id,
            "status": self.status.value,
            "actual_result": self.actual_result,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "evidence_files": list(self.evidence_files),
            "events_collected": self.events_collected,
            "errors": list(self.errors),
            "environment_hash": self.environment_hash,
            "test_version": self.test_version,
            "rule_version": self.rule_version,
            "sensor_availability": dict(self.sensor_availability),
            "deviations": list(self.deviations),
        }
