"""Experiment runner that orchestrates test execution, telemetry collection, and evidence saving."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .safety import SafetyChecker
from .test_case import TestCase, TestResult, TestStatus

logger = logging.getLogger(__name__)


class ExperimentRunner:
    def __init__(
        self,
        results_dir: str | Path,
        config_path: str | Path | None = None,
        environment_manifest: dict[str, Any] | None = None,
    ) -> None:
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = Path(config_path) if config_path else None
        self.environment_manifest = environment_manifest or {}
        self.safety_checker = SafetyChecker()
        self.run_id = f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
        self._run_dir = self.results_dir / self.run_id
        self._run_dir.mkdir(parents=True, exist_ok=True)

    def load_tests_from_yaml(self, path: str | Path) -> list[TestCase]:
        path = Path(path)
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        tests = []
        for entry in data.get("tests", []):
            tests.append(TestCase.from_dict(entry))
        return tests

    def run_all(self, test_cases: list[TestCase]) -> list[TestResult]:
        results: list[TestResult] = []
        logger.info("Starting run %s with %d test(s)", self.run_id, len(test_cases))
        self._save_manifest()

        for tc in test_cases:
            result = self.run_single(tc)
            results.append(result)

        self._save_summary(results)
        self._save_safety_audit()
        logger.info("Run %s complete: %d test(s) executed", self.run_id, len(results))
        return results

    def run_single(self, tc: TestCase) -> TestResult:
        safety = self.safety_checker.check(tc)
        if not safety.allowed:
            logger.warning("Test %s blocked by safety checker: %s", tc.test_id, safety.reason)
            return TestResult(
                test_id=tc.test_id,
                run_id=self.run_id,
                status=TestStatus.SKIPPED,
                actual_result=f"Blocked by safety checker: {safety.reason}",
                start_time=datetime.now(timezone.utc),
                end_time=datetime.now(timezone.utc),
                errors=[safety.reason],
            )

        prereq_errors = self._check_prerequisites(tc)
        if prereq_errors:
            logger.warning("Test %s missing prerequisites: %s", tc.test_id, prereq_errors)
            return TestResult(
                test_id=tc.test_id,
                run_id=self.run_id,
                status=TestStatus.SKIPPED,
                actual_result=f"Missing prerequisites: {'; '.join(prereq_errors)}",
                start_time=datetime.now(timezone.utc),
                end_time=datetime.now(timezone.utc),
                errors=prereq_errors,
            )

        tc.status = TestStatus.RUNNING
        start_time = datetime.now(timezone.utc)
        errors: list[str] = []
        actual_result = ""
        evidence_files: list[str] = []
        status = TestStatus.INDETERMINATE

        try:
            if tc.command and tc.command_type == "powershell":
                actual_result, exec_errors = self._run_powershell(tc.command, tc.timeout_seconds)
                errors.extend(exec_errors)
            elif tc.command and tc.command_type == "python":
                actual_result, exec_errors = self._run_python(tc.command, tc.timeout_seconds)
                errors.extend(exec_errors)
            elif tc.command:
                actual_result = f"Unsupported command_type: {tc.command_type}"
                errors.append(actual_result)
            else:
                actual_result = "No command specified; synthetic or manual test."

            if not errors:
                status = TestStatus.PASSED
            else:
                status = TestStatus.FAILED

        except subprocess.TimeoutExpired:
            actual_result = f"Test timed out after {tc.timeout_seconds}s"
            errors.append(actual_result)
            status = TestStatus.FAILED
        except Exception as exc:
            actual_result = f"Unexpected error: {exc}"
            errors.append(str(exc))
            status = TestStatus.FAILED

        end_time = datetime.now(timezone.utc)

        evidence_path = self._run_dir / f"{tc.test_id}_output.json"
        evidence_data = {
            "test_id": tc.test_id,
            "run_id": self.run_id,
            "command": tc.command,
            "output": actual_result,
            "errors": errors,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
        }
        with open(evidence_path, "w", encoding="utf-8") as f:
            json.dump(evidence_data, f, indent=2)
        evidence_files.append(str(evidence_path))

        if tc.cleanup_procedure:
            self._run_cleanup(tc.cleanup_procedure)

        result = TestResult(
            test_id=tc.test_id,
            run_id=self.run_id,
            status=status,
            actual_result=actual_result[:2000],
            start_time=start_time,
            end_time=end_time,
            evidence_files=evidence_files,
            errors=errors,
            environment_hash=self._env_hash(),
            test_version="1.0.0",
            sensor_availability=self._check_sensors(tc.required_sensors),
            deviations=[],
        )

        result_path = self._run_dir / f"{tc.test_id}_result.json"
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2)

        tc.status = status
        tc.actual_result = actual_result[:2000]
        return result

    def _run_powershell(self, command: str, timeout: int) -> tuple[str, list[str]]:
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            errors = []
            if proc.returncode != 0 and proc.stderr.strip():
                errors.append(proc.stderr.strip()[:1000])
            return proc.stdout.strip()[:2000], errors
        except FileNotFoundError:
            return "", ["powershell.exe not found; this test requires Windows."]

    def _run_python(self, command: str, timeout: int) -> tuple[str, list[str]]:
        proc = subprocess.run(
            ["python", "-I", "-c", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        errors = []
        if proc.returncode != 0 and proc.stderr.strip():
            errors.append(proc.stderr.strip()[:1000])
        return proc.stdout.strip()[:2000], errors

    def _run_cleanup(self, cleanup: str) -> None:
        try:
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cleanup],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception as exc:
            logger.warning("Cleanup failed: %s", exc)

    def _check_prerequisites(self, tc: TestCase) -> list[str]:
        missing = []
        for prereq in tc.prerequisites:
            if prereq == "windows":
                if os.name != "nt":
                    missing.append("Requires Windows OS")
            elif prereq == "admin":
                if os.name == "nt":
                    try:
                        import ctypes
                        if not ctypes.windll.shell32.IsUserAnAdmin():
                            missing.append("Requires administrator privileges")
                    except Exception:
                        missing.append("Cannot verify admin status")
            elif prereq.startswith("sensor:"):
                sensor = prereq.split(":", 1)[1]
                if not self._sensor_available(sensor):
                    missing.append(f"Sensor not available: {sensor}")
        return missing

    def _sensor_available(self, sensor: str) -> bool:
        available = self.environment_manifest.get("available_sensors", [])
        return sensor.lower() in [s.lower() for s in available]

    def _check_sensors(self, required: list[str]) -> dict[str, bool]:
        result = {}
        for sensor in required:
            result[sensor] = self._sensor_available(sensor)
        return result

    def _env_hash(self) -> str:
        raw = json.dumps(self.environment_manifest, sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def _save_manifest(self) -> None:
        manifest = {
            "run_id": self.run_id,
            "start_time": datetime.now(timezone.utc).isoformat(),
            "environment": self.environment_manifest,
        }
        path = self._run_dir / "manifest.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    def _save_summary(self, results: list[TestResult]) -> None:
        summary = {
            "run_id": self.run_id,
            "total": len(results),
            "passed": sum(1 for r in results if r.status == TestStatus.PASSED),
            "failed": sum(1 for r in results if r.status == TestStatus.FAILED),
            "skipped": sum(1 for r in results if r.status == TestStatus.SKIPPED),
            "indeterminate": sum(1 for r in results if r.status == TestStatus.INDETERMINATE),
            "results": [r.to_dict() for r in results],
        }
        path = self._run_dir / "summary.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    def _save_safety_audit(self) -> None:
        path = self._run_dir / "safety_audit.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.safety_checker.get_audit_log(), f, indent=2)
