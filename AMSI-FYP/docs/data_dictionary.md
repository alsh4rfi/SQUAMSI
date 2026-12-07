# Data Dictionary

## NormalizedEvent Schema

The common event schema used across all telemetry sources.

| Field | Type | Required | Description | Valid Values |
|-------|------|----------|-------------|--------------|
| `event_id` | string | Yes | Unique event identifier | UUID or prefixed string (e.g., `evt-001`) |
| `run_id` | string | Yes | Experiment run identifier | Format: `run-YYYYMMDD-NNN` |
| `test_case_id` | string | Yes | Associated test case | Format: `SIM-NNN`, `BEN-NNN`, or `ABL-NNN` |
| `timestamp_utc` | string | Yes | Event timestamp in UTC ISO 8601 | `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `host_id` | string | Yes | Hostname of the source machine | NetBIOS or FQDN |
| `source` | string | Yes | Telemetry source category | `PowerShell-ScriptBlock`, `PowerShell-ModuleLogging`, `Sysmon`, `Defender`, `ETW` |
| `provider` | string | Yes | Windows event provider name | e.g., `Microsoft-Windows-PowerShell` |
| `channel` | string | Yes | Event log channel | e.g., `Microsoft-Windows-PowerShell/Operational` |
| `event_code` | integer | Yes | Windows Event ID | Positive integer |
| `process_id` | integer | Yes | Process ID that generated the event | Non-negative integer |
| `parent_process_id` | integer | No | Parent process ID | Non-negative integer or `null` |
| `image_name` | string | No | Executable name | Filename (e.g., `powershell.exe`) |
| `user_context` | string | No | Security context | `DOMAIN\user`, `NT AUTHORITY\SYSTEM`, or `null` |
| `severity` | string | No | Event severity | `information`, `warning`, `medium`, `high`, `critical` |
| `indicator_tags` | list[string] | No | Classification tags | Kebab-case tags (e.g., `amsi-api-reference`) |
| `raw_event_reference` | string | No | Pointer to original event | URI format: `eventlog://channel/recordID` |
| `collection_status` | string | Yes | How event was obtained | `collected`, `synthetic`, `failed`, `unavailable` |
| `extra_fields` | dict | No | Source-specific fields | Varies by source |

## Absent vs. Unknown vs. Empty

| State | Representation | Meaning |
|-------|---------------|---------|
| Absent | `null` / field omitted | The field does not apply to this event type |
| Unknown | `"UNKNOWN"` | The field applies but the value could not be determined |
| Empty | `""` (empty string) | The field applies and was observed to be empty |
| Not collected | `collection_status: "unavailable"` | The telemetry source was not available |

## Test Case Schema

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `test_id` | string | Yes | Unique test identifier |
| `hypothesis` | string | Yes | What the test aims to demonstrate |
| `expected_telemetry` | list[string] | Yes | Expected source:event_code combinations |
| `required_sensors` | list[string] | Yes | Sensors that must be available |
| `test_category` | string | Yes | `baseline-control`, `suspicious-behaviour-simulation`, `telemetry-comparison`, `detection-comparison`, `ablation` |
| `safety_classification` | string | Yes | `safe-simulation`, `benign-control` |
| `prerequisites` | list[string] | Yes | Conditions that must be true |
| `execution_timeout_seconds` | integer | Yes | Max execution time |
| `cleanup_procedure` | string | Yes | How to restore state after test |
| `expected_result` | string | Yes | What should happen |
| `evidence_files` | list[string] | No | Paths to generated evidence |
| `actual_result` | string | No | What actually happened (filled after execution) |
| `status` | string | Yes | `pending`, `running`, `passed`, `failed`, `indeterminate`, `skipped` |

## Evidence File Types

| Extension | Format | Usage |
|-----------|--------|-------|
| `.jsonl` | JSON Lines | Event records, one JSON object per line |
| `.csv` | Comma-separated | Metric tables for export |
| `.json` | JSON | Configuration, manifests, reports |
| `.xml` | XML | Raw Windows Event Log exports |
| `.db` | SQLite | Experiment metadata, evidence registry |
| `.yaml` | YAML | Configuration files |
| `.png` / `.svg` | Image | Generated charts and figures |

## SQLite Metadata Tables

### `experiments`
| Column | Type | Description |
|--------|------|-------------|
| `run_id` | TEXT PRIMARY KEY | Run identifier |
| `started_at` | TEXT | ISO 8601 timestamp |
| `completed_at` | TEXT | ISO 8601 timestamp |
| `test_group` | TEXT | A, B, C, D, or E |
| `environment_hash` | TEXT | SHA-256 of environment manifest |
| `status` | TEXT | completed, failed, partial |

### `evidence_files`
| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PRIMARY KEY | Auto-increment |
| `run_id` | TEXT | Foreign key to experiments |
| `file_path` | TEXT | Relative path to evidence file |
| `file_type` | TEXT | jsonl, csv, xml, etc. |
| `checksum` | TEXT | SHA-256 hash |
| `record_count` | INTEGER | Number of records in file |
| `created_at` | TEXT | ISO 8601 timestamp |
