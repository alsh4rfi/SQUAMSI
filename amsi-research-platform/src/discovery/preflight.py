"""Environment preflight checker — read-only discovery of the host system."""

from __future__ import annotations

import ctypes
import datetime
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class CheckResult:
    name: str
    available: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def _run_ps(command: str, timeout: int = 30) -> str | None:
    """Run a PowerShell command and return stdout, or None on failure."""
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode == 0:
            return result.stdout.strip()
        return None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def _parse_ps_json(command: str, timeout: int = 30) -> dict | list | None:
    """Run a PowerShell command that outputs JSON and parse the result."""
    raw = _run_ps(f"{command} | ConvertTo-Json -Depth 4", timeout=timeout)
    if raw:
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    return None


class PreflightChecker:
    """Performs read-only preflight checks on the host system."""

    def __init__(self) -> None:
        self.results: list[CheckResult] = []
        self.timestamp_utc: str = ""
        self.host_id: str = ""

    def run_all(self) -> dict[str, Any]:
        self.timestamp_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.host_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self.results = []

        checks = [
            self._check_os_info,
            self._check_powershell,
            self._check_admin,
            self._check_defender,
            self._check_firewall,
            self._check_eventlog_channels,
            self._check_ps_logging,
            self._check_sysmon,
            self._check_etw_providers,
            self._check_disk_space,
            self._check_time_sync,
            self._check_dependencies,
            self._check_network,
        ]

        for check_fn in checks:
            try:
                result = check_fn()
                self.results.append(result)
            except Exception as exc:
                self.results.append(
                    CheckResult(
                        name=check_fn.__name__.replace("_check_", ""),
                        available=False,
                        error=str(exc),
                    )
                )

        return self._build_manifest()

    def _check_os_info(self) -> CheckResult:
        data: dict[str, Any] = {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "hostname": socket.gethostname(),
        }

        if platform.system() == "Windows":
            edition = _run_ps(
                "(Get-CimInstance Win32_OperatingSystem).Caption"
            )
            build = _run_ps(
                "(Get-CimInstance Win32_OperatingSystem).BuildNumber"
            )
            if edition:
                data["edition"] = edition
            if build:
                data["build_number"] = build

        return CheckResult(name="os_info", available=True, data=data)

    def _check_powershell(self) -> CheckResult:
        version = _run_ps("$PSVersionTable.PSVersion.ToString()")
        edition = _run_ps("$PSVersionTable.PSEdition")
        exec_policy = _run_ps("Get-ExecutionPolicy")

        available = version is not None
        data: dict[str, Any] = {}
        if version:
            data["version"] = version
        if edition:
            data["edition"] = edition
        if exec_policy:
            data["execution_policy"] = exec_policy

        return CheckResult(name="powershell", available=available, data=data)

    def _check_admin(self) -> CheckResult:
        is_admin = False
        if platform.system() == "Windows":
            try:
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            except (AttributeError, OSError):
                admin_check = _run_ps(
                    "([Security.Principal.WindowsPrincipal]"
                    "[Security.Principal.WindowsIdentity]::GetCurrent()"
                    ").IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
                )
                is_admin = admin_check == "True" if admin_check else False

        return CheckResult(
            name="admin_privileges",
            available=is_admin,
            data={"is_admin": is_admin},
        )

    def _check_defender(self) -> CheckResult:
        data: dict[str, Any] = {}

        status_json = _parse_ps_json("Get-MpComputerStatus")
        if isinstance(status_json, dict):
            fields_of_interest = [
                "AMServiceEnabled",
                "AntispywareEnabled",
                "AntivirusEnabled",
                "RealTimeProtectionEnabled",
                "AntivirusSignatureVersion",
                "AntispywareSignatureVersion",
                "AMProductVersion",
                "AMEngineVersion",
                "AntivirusSignatureLastUpdated",
            ]
            for f in fields_of_interest:
                if f in status_json:
                    data[f] = status_json[f]

            return CheckResult(
                name="defender",
                available=data.get("AntivirusEnabled", False) is True,
                data=data,
            )

        service_status = _run_ps(
            "(Get-Service -Name WinDefend -ErrorAction SilentlyContinue).Status"
        )
        if service_status:
            data["service_status"] = service_status
            return CheckResult(
                name="defender",
                available=service_status == "Running",
                data=data,
            )

        return CheckResult(
            name="defender",
            available=False,
            data=data,
            error="Could not query Defender status",
        )

    def _check_firewall(self) -> CheckResult:
        profiles_json = _parse_ps_json("Get-NetFirewallProfile | Select-Object Name, Enabled")
        if profiles_json:
            profiles = profiles_json if isinstance(profiles_json, list) else [profiles_json]
            return CheckResult(
                name="firewall",
                available=True,
                data={"profiles": profiles},
            )
        return CheckResult(
            name="firewall", available=False, error="Could not query firewall profiles"
        )

    def _check_eventlog_channels(self) -> CheckResult:
        channels_of_interest = [
            "Security",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-WMI-Activity/Operational",
        ]
        available_channels: list[str] = []
        unavailable_channels: list[str] = []

        for ch in channels_of_interest:
            check = _run_ps(
                f"try {{ Get-WinEvent -LogName '{ch}' -MaxEvents 1 "
                f"-ErrorAction Stop | Out-Null; 'OK' }} catch {{ 'FAIL' }}"
            )
            if check == "OK":
                available_channels.append(ch)
            else:
                unavailable_channels.append(ch)

        all_channels_raw = _run_ps(
            "Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | "
            "Where-Object { $_.RecordCount -gt 0 } | "
            "Select-Object -ExpandProperty LogName | Sort-Object"
        )
        all_active: list[str] = []
        if all_channels_raw:
            all_active = [c.strip() for c in all_channels_raw.splitlines() if c.strip()]

        return CheckResult(
            name="eventlog_channels",
            available=len(available_channels) > 0,
            data={
                "target_channels_available": available_channels,
                "target_channels_unavailable": unavailable_channels,
                "total_active_channels": len(all_active),
            },
        )

    def _check_ps_logging(self) -> CheckResult:
        data: dict[str, Any] = {}

        sbl = _run_ps(
            "try { (Get-ItemProperty "
            "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' "
            "-ErrorAction Stop).EnableScriptBlockLogging } catch { 'NOT_CONFIGURED' }"
        )
        data["script_block_logging"] = sbl if sbl else "UNKNOWN"

        ml = _run_ps(
            "try { (Get-ItemProperty "
            "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging' "
            "-ErrorAction Stop).EnableModuleLogging } catch { 'NOT_CONFIGURED' }"
        )
        data["module_logging"] = ml if ml else "UNKNOWN"

        transcription = _run_ps(
            "try { (Get-ItemProperty "
            "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription' "
            "-ErrorAction Stop).EnableTranscripting } catch { 'NOT_CONFIGURED' }"
        )
        data["transcription"] = transcription if transcription else "UNKNOWN"

        configured = any(
            v not in ("NOT_CONFIGURED", "UNKNOWN", "0", None)
            for v in data.values()
        )
        return CheckResult(
            name="ps_logging",
            available=configured,
            data=data,
        )

    def _check_sysmon(self) -> CheckResult:
        service = _run_ps(
            "(Get-Service -Name Sysmon* -ErrorAction SilentlyContinue | "
            "Select-Object -First 1).Status"
        )
        if service and service == "Running":
            version = _run_ps(
                "(Get-CimInstance Win32_Product | Where-Object "
                "{ $_.Name -like '*Sysmon*' } | Select-Object -First 1).Version"
            )
            config_hash = _run_ps("sysmon -c 2>&1 | Select-String 'HashingAlgorithm'")
            data: dict[str, Any] = {"service_status": service}
            if version:
                data["version"] = version
            if config_hash:
                data["config_info"] = config_hash
            return CheckResult(name="sysmon", available=True, data=data)

        exe_exists = shutil.which("sysmon") or shutil.which("Sysmon64")
        if exe_exists:
            return CheckResult(
                name="sysmon",
                available=False,
                data={"binary_found": exe_exists},
                error="Sysmon binary found but service not running",
            )
        return CheckResult(
            name="sysmon", available=False, error="Sysmon not installed"
        )

    def _check_etw_providers(self) -> CheckResult:
        target_providers = [
            "Microsoft-Antimalware-Scan-Interface",
            "Microsoft-Windows-Kernel-Audit-API-Calls",
            "Microsoft-Windows-PowerShell",
            "Microsoft-Windows-Windows Defender",
            "Microsoft-Windows-Sysmon",
        ]

        available_providers: list[str] = []
        unavailable_providers: list[str] = []

        for prov in target_providers:
            check = _run_ps(
                f"if (logman query providers '{prov}' 2>&1 | "
                f"Select-String -Quiet 'Provider') {{ 'OK' }} else {{ 'FAIL' }}"
            )
            if check == "OK":
                available_providers.append(prov)
            else:
                unavailable_providers.append(prov)

        return CheckResult(
            name="etw_providers",
            available=len(available_providers) > 0,
            data={
                "available": available_providers,
                "unavailable": unavailable_providers,
            },
        )

    def _check_disk_space(self) -> CheckResult:
        data: dict[str, Any] = {}
        if platform.system() == "Windows":
            disk = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
            data = {
                "total_gb": round(disk.total / (1024**3), 2),
                "free_gb": round(disk.free / (1024**3), 2),
                "used_pct": round((disk.used / disk.total) * 100, 1),
            }
        return CheckResult(
            name="disk_space",
            available=data.get("free_gb", 0) > 1.0,
            data=data,
        )

    def _check_time_sync(self) -> CheckResult:
        w32tm = _run_ps("w32tm /query /status 2>&1 | Select-Object -First 5")
        ntp_source = _run_ps("w32tm /query /source 2>&1")
        data: dict[str, Any] = {
            "utc_now": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if w32tm:
            data["w32tm_status"] = w32tm
        if ntp_source:
            data["ntp_source"] = ntp_source

        return CheckResult(name="time_sync", available=True, data=data)

    def _check_dependencies(self) -> CheckResult:
        deps: dict[str, str | None] = {}

        deps["python"] = sys.version
        deps["platform"] = platform.platform()

        for tool in ["git", "pip", "logman", "wevtutil", "sysmon", "Sysmon64"]:
            loc = shutil.which(tool)
            deps[tool] = loc if loc else None

        try:
            import yaml  # noqa: F401
            deps["pyyaml"] = "installed"
        except ImportError:
            deps["pyyaml"] = None

        return CheckResult(
            name="dependencies",
            available=True,
            data=deps,
        )

    def _check_network(self) -> CheckResult:
        data: dict[str, Any] = {}
        try:
            data["hostname"] = socket.gethostname()
            data["fqdn"] = socket.getfqdn()
        except OSError:
            pass

        adapters_json = _parse_ps_json(
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Select-Object InterfaceAlias, IPAddress, PrefixLength"
        )
        if adapters_json:
            addrs = adapters_json if isinstance(adapters_json, list) else [adapters_json]
            data["ipv4_addresses"] = addrs

        return CheckResult(name="network", available=True, data=data)

    def _build_manifest(self) -> dict[str, Any]:
        return {
            "manifest_version": "1.0",
            "generated_utc": self.timestamp_utc,
            "host_id": self.host_id,
            "checks": [asdict(r) for r in self.results],
        }

    def save_manifest(self, output_dir: str | Path) -> Path:
        manifest = self.run_all()
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filepath = output_dir / f"preflight_{ts}.json"
        filepath.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")
        return filepath


if __name__ == "__main__":
    checker = PreflightChecker()
    out = Path("results")
    path = checker.save_manifest(out)
    print(f"Preflight manifest saved to: {path}")
    for r in checker.results:
        status = "OK" if r.available else "MISSING"
        err = f" ({r.error})" if r.error else ""
        print(f"  [{status:7s}] {r.name}{err}")
