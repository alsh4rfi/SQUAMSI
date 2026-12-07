"""
Generate realistic sample detection results for dashboard development.
Models expected detection patterns based on published AMSI bypass research.
Run on the dev machine (Python) to populate results/sample/.
"""

import json
import os
import random
import uuid
from datetime import datetime, timedelta

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
SAMPLE_DIR = os.path.join(PROJECT_ROOT, "results", "sample")

os.makedirs(SAMPLE_DIR, exist_ok=True)

VARIANTS = [
    {"mode": "baseline", "layers": [], "tag": "baseline", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["EncryptedStrings"], "tag": "sultan-EncryptedStrings", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["ArithmeticPatch"], "tag": "sultan-ArithmeticPatch", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["ManualResolve"], "tag": "sultan-ManualResolve", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["DirectSyscall"], "tag": "sultan-DirectSyscall", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["EncryptedStrings", "ArithmeticPatch"], "tag": "sultan-EncryptedStrings+ArithmeticPatch", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["EncryptedStrings", "ManualResolve"], "tag": "sultan-EncryptedStrings+ManualResolve", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": ["DirectSyscall", "ManualResolve"], "tag": "sultan-DirectSyscall+ManualResolve", "target": "AmsiScanBuffer"},
    {"mode": "sultan", "layers": [], "tag": "sultan-full", "target": "AmsiScanBuffer"},
    {"mode": "baseline", "layers": [], "tag": "baseline-OpenSession", "target": "AmsiOpenSession"},
    {"mode": "baseline", "layers": [], "tag": "baseline-Initialize", "target": "AmsiInitialize"},
    {"mode": "sultan", "layers": [], "tag": "sultan-full-OpenSession", "target": "AmsiOpenSession"},
    {"mode": "sultan", "layers": [], "tag": "sultan-full-Initialize", "target": "AmsiInitialize"},
]

RUNS_PER_VARIANT = 3


def generate_result(variant, run_number):
    mode = variant["mode"]
    layers = variant["layers"]
    tag = variant["tag"]
    target = variant.get("target", "AmsiScanBuffer")
    ts = datetime.now() - timedelta(minutes=random.randint(1, 120))

    defender_detected = False
    sbl_detected = False
    etw_detected = False
    sysmon_detected = False
    defender_alerts = []
    script_block_logs = []
    etw_events = []
    sysmon_events = []
    bypass_success = False

    target_defender_modifier = {
        "AmsiScanBuffer": True,
        "AmsiOpenSession": True,
        "AmsiInitialize": False,
    }
    target_sbl_modifier = {
        "AmsiScanBuffer": True,
        "AmsiOpenSession": True,
        "AmsiInitialize": True,
    }

    if mode == "baseline":
        defender_detected = target_defender_modifier.get(target, True)
        sbl_detected = target_sbl_modifier.get(target, True)
        etw_detected = True
        sysmon_detected = True
        bypass_success = not defender_detected

        if defender_detected:
            defender_alerts = [
                {
                    "eventId": 1116,
                    "timestamp": (ts + timedelta(milliseconds=150)).isoformat(),
                    "message": f"Windows Defender detected threat: HackTool:PowerShell/AMSIBypass.A targeting {target}",
                    "level": "Warning",
                },
                {
                    "eventId": 1117,
                    "timestamp": (ts + timedelta(milliseconds=200)).isoformat(),
                    "message": "Windows Defender took action: Quarantine",
                    "level": "Warning",
                },
            ]

        script_block_logs = [
            {
                "eventId": 4104,
                "timestamp": (ts + timedelta(milliseconds=50)).isoformat(),
                "scriptBlockId": str(uuid.uuid4()),
                "contentMatch": sbl_detected,
                "contentSnippet": f'LoadLibrary("amsi.dll"); GetProcAddress(hAmsi, "{target}"); VirtualProtect(...); byte[] patch = new byte[] {{ 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3 }}; Marshal.Copy(...);',
            },
        ]

        etw_events = [
            {
                "eventId": 4103,
                "timestamp": (ts + timedelta(milliseconds=30)).isoformat(),
                "message": "CommandInvocation(Add-Type): BaselineBypass class with DllImport for kernel32.dll",
                "provider": "Microsoft-Windows-PowerShell",
            }
        ]

        sysmon_events = [
            {
                "eventId": 7,
                "timestamp": (ts + timedelta(milliseconds=100)).isoformat(),
                "message": f"Image loaded: amsi.dll by powershell.exe PID:{random.randint(1000, 9999)}",
            },
            {
                "eventId": 10,
                "timestamp": (ts + timedelta(milliseconds=120)).isoformat(),
                "message": "Process accessed: powershell.exe accessed amsi.dll memory with PAGE_READWRITE",
            },
        ]

        steps = [
            {"Step": "LoadLibrary", "Detail": "Loading amsi.dll via LoadLibrary", "Timestamp": (ts + timedelta(milliseconds=10)).isoformat()},
            {"Step": "GetProcAddress", "Detail": f"Resolving {target} via GetProcAddress", "Timestamp": (ts + timedelta(milliseconds=20)).isoformat()},
            {"Step": "VirtualProtect", "Detail": "Changing memory protection via VirtualProtect", "Timestamp": (ts + timedelta(milliseconds=30)).isoformat()},
            {"Step": "PatchWrite", "Detail": "Writing static patch bytes: B8 57 00 07 80 C3", "Timestamp": (ts + timedelta(milliseconds=40)).isoformat()},
            {"Step": "RestoreProtect", "Detail": "Restoring original memory protection", "Timestamp": (ts + timedelta(milliseconds=50)).isoformat()},
        ]

    else:
        has_encryption = len(layers) == 0 or "EncryptedStrings" in layers
        has_arithmetic = len(layers) == 0 or "ArithmeticPatch" in layers
        has_manual = len(layers) == 0 or "ManualResolve" in layers
        has_syscall = len(layers) == 0 or "DirectSyscall" in layers

        bypass_success = True
        target_reduces_defender = target == "AmsiInitialize"

        if (has_encryption and has_arithmetic) or target_reduces_defender:
            defender_detected = False
        else:
            defender_detected = True
            defender_alerts = [
                {
                    "eventId": 1116,
                    "timestamp": (ts + timedelta(milliseconds=150)).isoformat(),
                    "message": "Windows Defender detected suspicious content in PowerShell script",
                    "level": "Warning",
                }
            ]

        if has_encryption:
            sbl_detected = False
            script_block_logs = [
                {
                    "eventId": 4104,
                    "timestamp": (ts + timedelta(milliseconds=50)).isoformat(),
                    "scriptBlockId": str(uuid.uuid4()),
                    "contentMatch": False,
                    "contentSnippet": "Add-Type ... SQUBypass { XorDecrypt ... ManualGetExport ... BuildPatchArithmetic ...",
                }
            ]
        else:
            sbl_detected = True
            script_block_logs = [
                {
                    "eventId": 4104,
                    "timestamp": (ts + timedelta(milliseconds=50)).isoformat(),
                    "scriptBlockId": str(uuid.uuid4()),
                    "contentMatch": True,
                    "contentSnippet": "amsi.dll ... AmsiScanBuffer ... VirtualProtect ... Marshal.Copy ... patch bytes",
                }
            ]

        if has_syscall:
            etw_detected = False
        else:
            etw_detected = True
            etw_events = [
                {
                    "eventId": 4103,
                    "timestamp": (ts + timedelta(milliseconds=30)).isoformat(),
                    "message": "CommandInvocation(Add-Type): P/Invoke declarations detected",
                    "provider": "Microsoft-Windows-PowerShell",
                }
            ]

        if has_manual and has_syscall:
            sysmon_detected = False
        else:
            sysmon_detected = True
            sysmon_events = [
                {
                    "eventId": 7,
                    "timestamp": (ts + timedelta(milliseconds=100)).isoformat(),
                    "message": "Image loaded: amsi.dll by powershell.exe",
                }
            ]

        steps = [
            {"Step": "Init", "Detail": f"SQU mode: layers={layers or 'ALL'}", "Timestamp": (ts + timedelta(milliseconds=10)).isoformat()},
        ]
        if has_encryption:
            steps.append({"Step": "EncryptStrings", "Detail": "XOR-decrypting sensitive strings at runtime", "Timestamp": (ts + timedelta(milliseconds=15)).isoformat()})
        if has_manual:
            steps.append({"Step": "ManualPEResolve", "Detail": "Resolving target via PE export table walk", "Timestamp": (ts + timedelta(milliseconds=20)).isoformat()})
        else:
            steps.append({"Step": "GetProcAddress", "Detail": "Resolving target via standard GetProcAddress", "Timestamp": (ts + timedelta(milliseconds=20)).isoformat()})
        if has_syscall:
            steps.append({"Step": "DirectSyscall", "Detail": "NtProtectVirtualMemory via direct syscall", "Timestamp": (ts + timedelta(milliseconds=30)).isoformat()})
        else:
            steps.append({"Step": "VirtualProtect", "Detail": "Standard VirtualProtect call", "Timestamp": (ts + timedelta(milliseconds=30)).isoformat()})
        if has_arithmetic:
            steps.append({"Step": "ArithmeticPatch", "Detail": "Patch bytes computed via arithmetic", "Timestamp": (ts + timedelta(milliseconds=40)).isoformat()})
        else:
            steps.append({"Step": "StaticPatch", "Detail": "Static patch bytes written", "Timestamp": (ts + timedelta(milliseconds=40)).isoformat()})
        steps.append({"Step": "Complete", "Detail": "SQU bypass applied", "Timestamp": (ts + timedelta(milliseconds=50)).isoformat()})

    total_detections = (
        len(defender_alerts)
        + len([s for s in script_block_logs if s.get("contentMatch")])
        + len(etw_events)
        + len(sysmon_events)
    )

    return {
        "metadata": {
            "timestamp": ts.isoformat(),
            "runLabel": f"{tag}_run-{run_number:02d}",
            "mode": mode,
            "target": target,
            "variant": tag,
            "layers": layers,
            "isSampleData": True,
            "hostname": "AMSI-LAB-VM",
            "osVersion": "Microsoft Windows NT 10.0.22631.0",
            "psVersion": "5.1.22621.4111",
        },
        "bypassResult": {
            "executed": True,
            "success": bypass_success,
            "steps": steps,
            "error": "Windows Defender intercepted bypass attempt" if not bypass_success else None,
            "durationMs": random.randint(80, 350),
        },
        "detections": {
            "defenderAlerts": defender_alerts,
            "scriptBlockLogs": script_block_logs,
            "etwEvents": etw_events,
            "sysmonEvents": sysmon_events,
            "summary": {
                "defenderDetected": defender_detected,
                "scriptBlockDetected": sbl_detected,
                "etwDetected": etw_detected,
                "sysmonDetected": sysmon_detected,
                "totalDetections": total_detections,
            },
        },
        "functionalTest": {
            "triggerContent": "Invoke-Mimikatz",
            "amsiBlocked": not bypass_success,
            "bypassEffective": bypass_success,
        },
    }


def main():
    count = 0
    for variant in VARIANTS:
        for run in range(1, RUNS_PER_VARIANT + 1):
            result = generate_result(variant, run)
            filename = f"{variant['tag']}_run-{run:02d}.json"
            filepath = os.path.join(SAMPLE_DIR, filename)
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, default=str)
            count += 1
            print(f"  [{count}] {filename}")

    print(f"\nGenerated {count} sample result files in {SAMPLE_DIR}")


if __name__ == "__main__":
    main()
