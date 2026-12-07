"""Capability report — interprets preflight results into actionable guidance."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SensorStatus:
    name: str
    available: bool
    reason: str = ""


@dataclass
class ExperimentReadiness:
    experiment_id: str
    can_run: bool
    missing_sensors: list[str] = field(default_factory=list)
    notes: str = ""


EXPERIMENT_SENSOR_REQUIREMENTS: dict[str, list[str]] = {
    "baseline_benign_powershell": ["powershell", "eventlog_channels"],
    "baseline_benign_process": ["eventlog_channels"],
    "suspicious_api_string": ["powershell", "ps_logging", "eventlog_channels"],
    "memory_permission_change": ["powershell", "eventlog_channels", "etw_providers"],
    "defender_detection_test": ["defender", "eventlog_channels"],
    "sysmon_process_monitor": ["sysmon", "eventlog_channels"],
    "etw_amsi_trace": ["etw_providers"],
    "multi_source_correlation": ["eventlog_channels", "ps_logging", "etw_providers"],
    "telemetry_ablation": ["eventlog_channels", "ps_logging"],
}


class CapabilityReport:
    """Analyses a preflight manifest and produces a capability report."""

    def __init__(self, manifest: dict[str, Any]) -> None:
        self.manifest = manifest
        self._checks: dict[str, dict[str, Any]] = {}
        for check in manifest.get("checks", []):
            self._checks[check["name"]] = check

    def get_sensor_status(self) -> list[SensorStatus]:
        sensors = []
        sensor_checks = {
            "defender": "Microsoft Defender Antivirus",
            "eventlog_channels": "Windows Event Log channels",
            "ps_logging": "PowerShell script/module logging",
            "sysmon": "Sysmon process monitor",
            "etw_providers": "ETW security providers",
        }
        for key, label in sensor_checks.items():
            check = self._checks.get(key)
            if check is None:
                sensors.append(SensorStatus(label, False, "Check did not run"))
            elif check.get("available"):
                sensors.append(SensorStatus(label, True))
            else:
                reason = check.get("error", "Not available or not configured")
                sensors.append(SensorStatus(label, False, reason))
        return sensors

    def get_experiment_readiness(self) -> list[ExperimentReadiness]:
        results = []
        for exp_id, required in EXPERIMENT_SENSOR_REQUIREMENTS.items():
            missing = []
            for sensor_key in required:
                check = self._checks.get(sensor_key)
                if check is None or not check.get("available"):
                    missing.append(sensor_key)

            can_run = len(missing) == 0
            notes = ""
            if not can_run:
                notes = f"Missing: {', '.join(missing)}"

            results.append(
                ExperimentReadiness(
                    experiment_id=exp_id,
                    can_run=can_run,
                    missing_sensors=missing,
                    notes=notes,
                )
            )
        return results

    def get_missing_prerequisites(self) -> list[str]:
        missing = []
        admin = self._checks.get("admin_privileges", {})
        if not admin.get("available"):
            missing.append(
                "Administrator privileges required for full telemetry collection"
            )

        ps_log = self._checks.get("ps_logging", {})
        if not ps_log.get("available"):
            missing.append(
                "PowerShell ScriptBlock/Module logging not configured — "
                "enable via Group Policy or registry"
            )

        sysmon = self._checks.get("sysmon", {})
        if not sysmon.get("available"):
            missing.append(
                "Sysmon not installed or not running — "
                "install from Sysinternals and apply a configuration"
            )

        defender = self._checks.get("defender", {})
        if not defender.get("available"):
            missing.append(
                "Defender not running or not detected — "
                "ensure Windows Defender Antivirus is enabled"
            )

        disk = self._checks.get("disk_space", {})
        free_gb = disk.get("data", {}).get("free_gb", 0)
        if free_gb < 2.0:
            missing.append(
                f"Low disk space ({free_gb} GB free) — recommend at least 2 GB"
            )

        return missing

    def get_recommendations(self) -> list[str]:
        recs = []

        ps_log = self._checks.get("ps_logging", {})
        ps_data = ps_log.get("data", {})
        if ps_data.get("script_block_logging") in ("NOT_CONFIGURED", "UNKNOWN", "0"):
            recs.append(
                "Enable ScriptBlock Logging: "
                "Set HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell"
                "\\ScriptBlockLogging\\EnableScriptBlockLogging = 1"
            )
        if ps_data.get("module_logging") in ("NOT_CONFIGURED", "UNKNOWN", "0"):
            recs.append(
                "Enable Module Logging: "
                "Set HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell"
                "\\ModuleLogging\\EnableModuleLogging = 1 "
                "and list target modules under ModuleNames"
            )

        sysmon = self._checks.get("sysmon", {})
        if not sysmon.get("available"):
            recs.append(
                "Install Sysmon with a research-oriented configuration "
                "(e.g. SwiftOnSecurity or Olaf Hartong's modular config)"
            )

        etw = self._checks.get("etw_providers", {})
        etw_unavail = etw.get("data", {}).get("unavailable", [])
        if "Microsoft-Antimalware-Scan-Interface" in etw_unavail:
            recs.append(
                "The Microsoft-Antimalware-Scan-Interface ETW provider was not found — "
                "verify AMSI is functioning and logman can enumerate it"
            )

        return recs

    def summary(self) -> dict[str, Any]:
        sensors = self.get_sensor_status()
        experiments = self.get_experiment_readiness()
        return {
            "host_id": self.manifest.get("host_id"),
            "generated_utc": self.manifest.get("generated_utc"),
            "sensors": {
                "available": [s.name for s in sensors if s.available],
                "unavailable": [
                    {"name": s.name, "reason": s.reason}
                    for s in sensors
                    if not s.available
                ],
            },
            "experiments": {
                "runnable": [e.experiment_id for e in experiments if e.can_run],
                "blocked": [
                    {"id": e.experiment_id, "missing": e.missing_sensors}
                    for e in experiments
                    if not e.can_run
                ],
            },
            "missing_prerequisites": self.get_missing_prerequisites(),
            "recommendations": self.get_recommendations(),
        }
