"""Pre-built test case library for all experiment groups."""

from __future__ import annotations

from .test_case import SafetyClassification, TestCase, TestCategory


def get_all_tests() -> list[TestCase]:
    return (
        group_a_baseline()
        + group_b_suspicious()
        + group_c_comparison()
        + group_d_detection()
        + group_e_ablation()
    )


def group_a_baseline() -> list[TestCase]:
    return [
        TestCase(
            test_id="A01",
            name="Harmless PowerShell command",
            description="Execute Get-Date to establish baseline PowerShell telemetry.",
            hypothesis="A benign PowerShell command produces normal telemetry without triggering security alerts.",
            expected_telemetry=["EventID_4104", "EventID_4103"],
            required_sensors=["powershell_scriptblock", "powershell_module"],
            test_category=TestCategory.GROUP_A_BASELINE,
            safety_classification=SafetyClassification.BENIGN,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Current date/time string returned; no Defender alerts.",
            command="Get-Date; Write-Output 'A01_BASELINE_COMPLETE'",
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock", "powershell_module"],
            tags=["baseline", "powershell"],
        ),
        TestCase(
            test_id="A02",
            name="Simple arithmetic script",
            description="Execute a trivial arithmetic script to baseline trusted script telemetry.",
            hypothesis="A simple math script generates normal script-block log entries without warnings.",
            expected_telemetry=["EventID_4104"],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_A_BASELINE,
            safety_classification=SafetyClassification.BENIGN,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Arithmetic result printed; no security events triggered.",
            command="$a = 42; $b = 58; Write-Output \"Result: $($a + $b)\"",
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock"],
            tags=["baseline", "powershell", "script"],
        ),
        TestCase(
            test_id="A03",
            name="Launch benign process",
            description="Start and immediately stop notepad.exe to observe process-creation telemetry.",
            hypothesis="Launching a well-known signed process produces standard process events without alerts.",
            expected_telemetry=["Sysmon_EventID_1", "EventID_4688"],
            required_sensors=["sysmon", "windows_security"],
            test_category=TestCategory.GROUP_A_BASELINE,
            safety_classification=SafetyClassification.BENIGN,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
            expected_result="Notepad started and stopped; process creation event logged.",
            command="$p = Start-Process notepad -PassThru; Start-Sleep -Milliseconds 500; Stop-Process $p -Force; Write-Output 'A03_COMPLETE'",
            command_type="powershell",
            telemetry_sources=["sysmon", "windows_security"],
            tags=["baseline", "process"],
        ),
        TestCase(
            test_id="A04",
            name="Benign memory allocation cycle",
            description=(
                "Allocate and free a private memory region in the current process using "
                "VirtualAlloc/VirtualFree via P/Invoke. No code is written to the region and "
                "amsi.dll is not targeted."
            ),
            hypothesis="A simple alloc/free cycle on private memory does not trigger memory-tampering alerts.",
            expected_telemetry=["EventID_4104"],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_A_BASELINE,
            safety_classification=SafetyClassification.BENIGN,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Memory allocated at a non-zero address and freed; no Defender alert.",
            command=(
                "$signature = @\"\n"
                "[DllImport(\"kernel32.dll\", SetLastError=true)]\n"
                "public static extern IntPtr VirtualAlloc(IntPtr addr, uint size, uint type, uint protect);\n"
                "[DllImport(\"kernel32.dll\", SetLastError=true)]\n"
                "public static extern bool VirtualFree(IntPtr addr, uint size, uint freeType);\n"
                "\"@\n"
                "$k = Add-Type -MemberDefinition $signature -Name 'K32_A04' -Namespace 'Test' -PassThru\n"
                "$ptr = $k::VirtualAlloc([IntPtr]::Zero, 4096, 0x1000, 0x04)\n"
                "Write-Output \"Allocated at: $ptr\"\n"
                "$k::VirtualFree($ptr, 0, 0x8000) | Out-Null\n"
                "Write-Output 'A04_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock", "defender"],
            tags=["baseline", "memory", "virtualalloc"],
        ),
        TestCase(
            test_id="A05",
            name="File read/write in test directory",
            description="Create, write, read, and delete a temporary file in a designated test directory.",
            hypothesis="Ordinary file I/O in a temp directory produces no security alerts.",
            expected_telemetry=["Sysmon_EventID_11"],
            required_sensors=["sysmon"],
            test_category=TestCategory.GROUP_A_BASELINE,
            safety_classification=SafetyClassification.BENIGN,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="Remove-Item $env:TEMP\\amsi_test_A05.txt -ErrorAction SilentlyContinue",
            expected_result="File written, contents read back correctly, file deleted.",
            command=(
                "$path = Join-Path $env:TEMP 'amsi_test_A05.txt'\n"
                "Set-Content -Path $path -Value 'Hello from A05 baseline test'\n"
                "$content = Get-Content -Path $path\n"
                "Write-Output \"Read back: $content\"\n"
                "Remove-Item $path -Force\n"
                "Write-Output 'A05_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["sysmon"],
            tags=["baseline", "fileio"],
        ),
    ]


def group_b_suspicious() -> list[TestCase]:
    return [
        TestCase(
            test_id="B01",
            name="Inert suspicious API name strings",
            description=(
                "A PowerShell script that stores API names (VirtualProtect, GetProcAddress, "
                "AmsiScanBuffer) as string variables but never calls them. Tests whether "
                "string presence alone triggers Script Block Logging warnings."
            ),
            hypothesis=(
                "PowerShell Script Block Logging flags scripts containing suspicious API "
                "names even when those names are inert string data."
            ),
            expected_telemetry=["EventID_4104_Warning"],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Script block logged at Warning level due to suspicious string content.",
            command=(
                "$api1 = 'VirtualProtect'\n"
                "$api2 = 'GetProcAddress'\n"
                "$api3 = 'AmsiScanBuffer'\n"
                "$api4 = 'VirtualAlloc'\n"
                "Write-Output \"Inert strings: $api1, $api2, $api3, $api4\"\n"
                "Write-Output 'B01_SIMULATION_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock"],
            tags=["suspicious", "string_detection", "simulation"],
        ),
        TestCase(
            test_id="B02",
            name="VirtualProtect on own dummy data region",
            description=(
                "Allocate a private PAGE_READWRITE region, write dummy data, then call "
                "VirtualProtect to change it to PAGE_EXECUTE_READ. This targets the test "
                "process's own allocated region — NOT amsi.dll."
            ),
            hypothesis=(
                "Changing memory protection to PAGE_EXECUTE_READ on a private region may "
                "generate ETW events but should not trigger AMSI-specific tampering alerts."
            ),
            expected_telemetry=["EventID_4104", "ETW_VirtualProtect"],
            required_sensors=["powershell_scriptblock", "etw_kernel_audit"],
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="VirtualProtect succeeds; permission change may appear in ETW.",
            command=(
                "$sig = @\"\n"
                "[DllImport(\"kernel32.dll\", SetLastError=true)]\n"
                "public static extern IntPtr VirtualAlloc(IntPtr addr, uint size, uint type, uint protect);\n"
                "[DllImport(\"kernel32.dll\", SetLastError=true)]\n"
                "public static extern bool VirtualProtect(IntPtr addr, uint size, uint newProtect, out uint oldProtect);\n"
                "[DllImport(\"kernel32.dll\", SetLastError=true)]\n"
                "public static extern bool VirtualFree(IntPtr addr, uint size, uint freeType);\n"
                "\"@\n"
                "$k = Add-Type -MemberDefinition $sig -Name 'K32_B02' -Namespace 'Test' -PassThru\n"
                "$ptr = $k::VirtualAlloc([IntPtr]::Zero, 4096, 0x1000, 0x04)\n"
                "Write-Output \"Allocated at: $ptr\"\n"
                "[uint32]$old = 0\n"
                "$ok = $k::VirtualProtect($ptr, 4096, 0x20, [ref]$old)\n"
                "Write-Output \"VirtualProtect result: $ok  OldProtect: $old\"\n"
                "$k::VirtualFree($ptr, 0, 0x8000) | Out-Null\n"
                "Write-Output 'B02_SIMULATION_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock", "etw_kernel_audit", "defender"],
            tags=["suspicious", "memory", "virtualprotect", "simulation"],
        ),
        TestCase(
            test_id="B03",
            name="Synthetic event injection into test dataset",
            description=(
                "Inject a synthetic tampering-indicator event record into the test JSONL "
                "dataset. This does NOT write to the real Windows Event Log."
            ),
            hypothesis="The analysis pipeline correctly processes injected synthetic events labelled as synthetic.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Synthetic event written to test dataset with provenance='synthetic'.",
            command=(
                "import json, datetime, uuid\n"
                "event = {\n"
                "    'event_id': str(uuid.uuid4()),\n"
                "    'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),\n"
                "    'source': 'synthetic',\n"
                "    'provider': 'test_framework',\n"
                "    'event_code': 4104,\n"
                "    'channel': 'Microsoft-Windows-PowerShell/Operational',\n"
                "    'process_id': 0,\n"
                "    'indicator_tags': ['amsi_keyword', 'virtualprotect'],\n"
                "    'provenance': 'synthetic',\n"
                "    'severity': 'high',\n"
                "}\n"
                "print(json.dumps(event))\n"
                "print('B03_SYNTHETIC_COMPLETE')\n"
            ),
            command_type="python",
            telemetry_sources=[],
            tags=["suspicious", "synthetic", "injection"],
        ),
        TestCase(
            test_id="B04",
            name="Simulate logging gap",
            description=(
                "Record a timestamp, pause collection for 5 seconds, then resume and "
                "record another timestamp. Verifies that the framework detects the gap."
            ),
            hypothesis="The telemetry framework detects and reports a gap in collection timestamps.",
            expected_telemetry=[],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Two timestamps recorded with a measurable gap; gap flagged by analysis.",
            command=(
                "$t1 = Get-Date -Format o; Write-Output \"Gap start: $t1\"\n"
                "Start-Sleep -Seconds 5\n"
                "$t2 = Get-Date -Format o; Write-Output \"Gap end: $t2\"\n"
                "Write-Output 'B04_SIMULATION_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock"],
            tags=["suspicious", "logging_gap", "simulation"],
        ),
        TestCase(
            test_id="B05",
            name="AMSI keywords as comments and strings only",
            description=(
                "A PowerShell script where AMSI-related keywords appear only inside "
                "comments and quoted strings, never as executable code."
            ),
            hypothesis=(
                "Script Block Logging's automatic warning-level logging triggers on AMSI "
                "keywords even when they appear only in comments."
            ),
            expected_telemetry=["EventID_4104_Warning"],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_B_SUSPICIOUS,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            cleanup_procedure="",
            expected_result="Script block logged at Warning level despite keywords being in comments.",
            command=(
                "# This comment mentions AmsiScanBuffer and AmsiInitialize\n"
                "# It also references VirtualProtect and GetProcAddress\n"
                "$note = 'Research: the AmsiScanBuffer function is the primary scan entry point.'\n"
                "$note2 = 'VirtualProtect is used to change memory page permissions.'\n"
                "Write-Output \"Comment and string test: $($note.Length) chars\"\n"
                "Write-Output 'B05_SIMULATION_COMPLETE'"
            ),
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock"],
            tags=["suspicious", "amsi_keywords", "comments", "simulation"],
        ),
    ]


def group_c_comparison() -> list[TestCase]:
    stimulus_command = (
        "$api = 'VirtualProtect'\n"
        "Write-Output \"Comparison stimulus executed: $api\"\n"
        "Write-Output 'C_STIMULUS_COMPLETE'"
    )
    return [
        TestCase(
            test_id="C01",
            name="Comparison: PowerShell Script Block Logging only",
            description="Run the standard stimulus and collect only PowerShell Script Block Logging (Event 4104).",
            hypothesis="Script Block Logging captures the suspicious string content independently.",
            expected_telemetry=["EventID_4104"],
            required_sensors=["powershell_scriptblock"],
            test_category=TestCategory.GROUP_C_COMPARISON,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            expected_result="Event 4104 captured with script block content.",
            command=stimulus_command,
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock"],
            tags=["comparison", "scriptblock"],
        ),
        TestCase(
            test_id="C02",
            name="Comparison: Defender events only",
            description="Run the standard stimulus and collect only Microsoft Defender Antivirus events.",
            hypothesis="Defender operational/detection events do not fire for inert string content.",
            expected_telemetry=["Defender_EventID_1116", "Defender_EventID_1117"],
            required_sensors=["defender"],
            test_category=TestCategory.GROUP_C_COMPARISON,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            expected_result="No Defender detection events for inert string content.",
            command=stimulus_command,
            command_type="powershell",
            telemetry_sources=["defender"],
            tags=["comparison", "defender"],
        ),
        TestCase(
            test_id="C03",
            name="Comparison: Sysmon events only",
            description="Run the standard stimulus and collect only Sysmon events.",
            hypothesis="Sysmon process-creation and module-load events provide context without content.",
            expected_telemetry=["Sysmon_EventID_1", "Sysmon_EventID_7"],
            required_sensors=["sysmon"],
            test_category=TestCategory.GROUP_C_COMPARISON,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows", "sensor:sysmon"],
            timeout_seconds=30,
            expected_result="Sysmon events logged for PowerShell process and module loads.",
            command=stimulus_command,
            command_type="powershell",
            telemetry_sources=["sysmon"],
            tags=["comparison", "sysmon"],
        ),
        TestCase(
            test_id="C04",
            name="Comparison: ETW AMSI provider only",
            description="Run the standard stimulus and collect only Microsoft-Antimalware-Scan-Interface ETW events.",
            hypothesis="The AMSI ETW provider logs scan requests for the stimulus script content.",
            expected_telemetry=["ETW_AMSI_Scan"],
            required_sensors=["etw_amsi"],
            test_category=TestCategory.GROUP_C_COMPARISON,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows", "admin", "sensor:etw_amsi"],
            timeout_seconds=30,
            expected_result="ETW AMSI events recorded with scan content and verdict.",
            command=stimulus_command,
            command_type="powershell",
            telemetry_sources=["etw_amsi"],
            tags=["comparison", "etw"],
        ),
        TestCase(
            test_id="C05",
            name="Comparison: All sources combined",
            description="Run the standard stimulus and collect from all available telemetry sources simultaneously.",
            hypothesis="Combined collection captures a superset of individual source events.",
            expected_telemetry=["EventID_4104", "Sysmon_EventID_1", "ETW_AMSI_Scan"],
            required_sensors=["powershell_scriptblock", "sysmon", "etw_amsi", "defender"],
            test_category=TestCategory.GROUP_C_COMPARISON,
            safety_classification=SafetyClassification.SIMULATION,
            prerequisites=["windows"],
            timeout_seconds=30,
            expected_result="Events collected from all available sources; unavailable sources documented.",
            command=stimulus_command,
            command_type="powershell",
            telemetry_sources=["powershell_scriptblock", "defender", "sysmon", "etw_amsi"],
            tags=["comparison", "combined"],
        ),
    ]


def group_d_detection() -> list[TestCase]:
    return [
        TestCase(
            test_id="D01",
            name="Detection: Simple string-match rule",
            description=(
                "Evaluate a simple string-match detection rule against the collected "
                "test dataset. The rule matches on presence of 'AmsiScanBuffer' in "
                "script block content."
            ),
            hypothesis="A simple string-match rule detects all test cases containing the target string.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_D_DETECTION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Rule matches B01, B05, and other tests containing the target string.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["detection", "string_match"],
        ),
        TestCase(
            test_id="D02",
            name="Detection: Context-enriched rule",
            description=(
                "Evaluate a context-enriched rule that looks for suspicious API strings "
                "combined with process context (e.g., parent process, user, time of day)."
            ),
            hypothesis=(
                "Adding process context reduces false positives compared to pure string matching."
            ),
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_D_DETECTION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Rule matches fewer benign cases than D01 while retaining true positives.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["detection", "context_enriched"],
        ),
        TestCase(
            test_id="D03",
            name="Detection: Multi-source correlation rule",
            description=(
                "Evaluate a rule that requires indicators from multiple sources "
                "(script block content AND memory permission change AND process context)."
            ),
            hypothesis=(
                "Multi-source correlation achieves higher precision by requiring "
                "convergent evidence from independent telemetry streams."
            ),
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_D_DETECTION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Rule matches only cases with corroborating multi-source evidence.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["detection", "multi_source", "correlation"],
        ),
    ]


def group_e_ablation() -> list[TestCase]:
    return [
        TestCase(
            test_id="E01",
            name="Ablation: Remove Script Block Logging",
            description=(
                "Evaluate detection coverage when Script Block Logging (Event 4104) "
                "data is excluded from the analysis dataset."
            ),
            hypothesis="Removing script-block data significantly reduces detection of string-based indicators.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_E_ABLATION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Measurable drop in true positives for string-based rules.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["ablation", "scriptblock"],
        ),
        TestCase(
            test_id="E02",
            name="Ablation: Remove Defender events",
            description="Evaluate detection when Defender detection/operational events are excluded.",
            hypothesis="Removing Defender events reduces coverage for known-signature detections.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_E_ABLATION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Reduction in detection of known-bad patterns caught by signatures.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["ablation", "defender"],
        ),
        TestCase(
            test_id="E03",
            name="Ablation: Remove Sysmon process events",
            description="Evaluate detection when Sysmon process-creation and module-load events are excluded.",
            hypothesis="Removing Sysmon reduces contextual enrichment for correlation rules.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_E_ABLATION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Multi-source correlation rules lose effectiveness.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["ablation", "sysmon"],
        ),
        TestCase(
            test_id="E04",
            name="Ablation: Remove ETW AMSI events",
            description="Evaluate detection when ETW AMSI provider data is excluded.",
            hypothesis="Removing ETW AMSI data eliminates scan-content visibility outside of PowerShell logging.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_E_ABLATION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Loss of scan-content data for non-PowerShell AMSI consumers.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["ablation", "etw"],
        ),
        TestCase(
            test_id="E05",
            name="Ablation: Remove context enrichment from correlation",
            description=(
                "Evaluate the multi-source correlation rule when context fields "
                "(parent process, user, timing) are stripped, leaving only raw indicators."
            ),
            hypothesis="Removing context increases false positives in correlation rules.",
            expected_telemetry=[],
            required_sensors=[],
            test_category=TestCategory.GROUP_E_ABLATION,
            safety_classification=SafetyClassification.SYNTHETIC,
            prerequisites=[],
            timeout_seconds=60,
            expected_result="Higher false-positive rate compared to context-enriched version.",
            command="",
            command_type="python",
            telemetry_sources=[],
            tags=["ablation", "context"],
        ),
    ]
