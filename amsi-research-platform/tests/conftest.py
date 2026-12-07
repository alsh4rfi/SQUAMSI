"""Shared pytest fixtures for the AMSI research platform test suite."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir():
    return FIXTURES_DIR


@pytest.fixture
def positive_events():
    with open(FIXTURES_DIR / "positive_events.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def negative_events():
    with open(FIXTURES_DIR / "negative_events.json", "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def sample_eventlog_xml():
    with open(FIXTURES_DIR / "sample_eventlog.xml", "r", encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def sample_sysmon_xml():
    with open(FIXTURES_DIR / "sample_sysmon.xml", "r", encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def tmp_evidence_dir(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    return evidence


@pytest.fixture
def tmp_results_dir(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    return results


@pytest.fixture
def sample_normalized_event():
    return {
        "event_id": "evt-001",
        "run_id": "run-20261020-001",
        "test_case_id": "SIM-001",
        "timestamp_utc": "2026-10-20T10:15:30.000Z",
        "host_id": "TESTLAB-PC",
        "source": "PowerShell-ScriptBlock",
        "provider": "Microsoft-Windows-PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_code": 4104,
        "process_id": 5432,
        "parent_process_id": 1200,
        "image_name": "powershell.exe",
        "user_context": "TESTLAB\\testuser",
        "severity": "warning",
        "indicator_tags": ["amsi-api-reference", "suspicious-string"],
        "raw_event_reference": "eventlog://Microsoft-Windows-PowerShell/Operational/12345",
        "collection_status": "collected",
    }


@pytest.fixture
def sample_benign_event():
    return {
        "event_id": "evt-100",
        "run_id": "run-20261020-001",
        "test_case_id": "BEN-001",
        "timestamp_utc": "2026-10-20T09:00:00.000Z",
        "host_id": "TESTLAB-PC",
        "source": "PowerShell-ScriptBlock",
        "provider": "Microsoft-Windows-PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_code": 4104,
        "process_id": 3210,
        "parent_process_id": 1100,
        "image_name": "powershell.exe",
        "user_context": "TESTLAB\\testuser",
        "severity": "information",
        "indicator_tags": [],
        "raw_event_reference": "eventlog://Microsoft-Windows-PowerShell/Operational/12340",
        "collection_status": "collected",
    }


@pytest.fixture
def sample_test_case():
    return {
        "test_id": "SIM-001",
        "hypothesis": "A PowerShell script containing AMSI-related API name strings triggers Script Block Logging at warning level",
        "expected_telemetry": ["PowerShell-ScriptBlock:4104"],
        "required_sensors": ["PowerShell-ScriptBlock"],
        "test_category": "suspicious-behaviour-simulation",
        "safety_classification": "safe-simulation",
        "prerequisites": ["PowerShell Script Block Logging enabled"],
        "execution_timeout_seconds": 30,
        "cleanup_procedure": "No cleanup required; script is read-only",
        "expected_result": "Event 4104 logged at warning level with suspicious string match",
        "evidence_files": [],
        "actual_result": None,
        "status": "pending",
    }


@pytest.fixture
def correlated_event_set():
    base_ts = "2026-10-20T10:15:"
    return [
        {
            "event_id": "evt-010",
            "run_id": "run-20261020-001",
            "test_case_id": "SIM-001",
            "timestamp_utc": f"{base_ts}29.800Z",
            "host_id": "TESTLAB-PC",
            "source": "PowerShell-ModuleLogging",
            "provider": "Microsoft-Windows-PowerShell",
            "channel": "Microsoft-Windows-PowerShell/Operational",
            "event_code": 4103,
            "process_id": 5432,
            "parent_process_id": 1200,
            "image_name": "powershell.exe",
            "user_context": "TESTLAB\\testuser",
            "severity": "medium",
            "indicator_tags": ["module-logging", "add-type-suspicious"],
            "raw_event_reference": "eventlog://PS/4103/1",
            "collection_status": "collected",
        },
        {
            "event_id": "evt-011",
            "run_id": "run-20261020-001",
            "test_case_id": "SIM-001",
            "timestamp_utc": f"{base_ts}30.000Z",
            "host_id": "TESTLAB-PC",
            "source": "PowerShell-ScriptBlock",
            "provider": "Microsoft-Windows-PowerShell",
            "channel": "Microsoft-Windows-PowerShell/Operational",
            "event_code": 4104,
            "process_id": 5432,
            "parent_process_id": 1200,
            "image_name": "powershell.exe",
            "user_context": "TESTLAB\\testuser",
            "severity": "warning",
            "indicator_tags": ["amsi-api-reference"],
            "raw_event_reference": "eventlog://PS/4104/1",
            "collection_status": "collected",
        },
        {
            "event_id": "evt-012",
            "run_id": "run-20261020-001",
            "test_case_id": "SIM-001",
            "timestamp_utc": f"{base_ts}31.500Z",
            "host_id": "TESTLAB-PC",
            "source": "Sysmon",
            "provider": "Microsoft-Windows-Sysmon",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "event_code": 10,
            "process_id": 6789,
            "parent_process_id": 5432,
            "image_name": "test_harness.exe",
            "user_context": "TESTLAB\\testuser",
            "severity": "high",
            "indicator_tags": ["memory-protection-change"],
            "raw_event_reference": "sysmon://10/56800",
            "collection_status": "collected",
        },
    ]


@pytest.fixture
def mock_environment_manifest():
    return {
        "hostname": "TESTLAB-PC",
        "os_version": "Windows 11 Pro",
        "os_build": "26100.1",
        "architecture": "x64",
        "powershell_version": "5.1.26100.1",
        "is_admin": True,
        "defender_status": "running",
        "defender_sig_version": "1.420.100.0",
        "script_block_logging": True,
        "module_logging": True,
        "sysmon_installed": True,
        "sysmon_version": "15.0",
        "available_etw_providers": [
            "Microsoft-Antimalware-Scan-Interface",
            "Microsoft-Windows-PowerShell",
        ],
        "collected_at": "2026-10-20T08:00:00.000Z",
    }
