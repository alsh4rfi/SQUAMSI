# Troubleshooting Guide

## Preflight Issues

### Script Block Logging Not Enabled
**Symptom**: Preflight reports `script_block_logging: false`

**Solution**:
```powershell
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
```
Restart the PowerShell session after enabling.

### Sysmon Not Installed
**Symptom**: Preflight reports `sysmon_installed: false`

**Solution**: Download Sysmon from the official Sysinternals page. Install with a suitable configuration file. Verify with:
```powershell
Get-Service Sysmon64 -ErrorAction SilentlyContinue
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1
```

### Insufficient Privileges
**Symptom**: Preflight reports `is_admin: false`

**Solution**: Run PowerShell as Administrator. Right-click PowerShell and select "Run as administrator".

### Time Synchronisation Off
**Symptom**: Preflight reports clock skew > 1 second

**Solution**:
```powershell
w32tm /resync /force
w32tm /query /status
```

## Collection Issues

### No Events Collected
**Possible causes**:
1. Logging not enabled — re-run preflight
2. Event log cleared — check event log size and retention settings
3. Wrong time range — verify the collection time window covers the experiment
4. Insufficient permissions — must run as administrator

### Duplicate Events
**Symptom**: Same event appears multiple times in JSONL output

**Solution**: The normalisation layer detects duplicates by (provider, event_code, process_id, timestamp). If duplicates persist, check whether the collector ran multiple times for the same window.

### Malformed Events
**Symptom**: JSON parse errors when reading collected events

**Solution**: Check the raw XML export for encoding issues. The collector writes UTF-8; if the source uses a different encoding, conversion may be needed.

## Experiment Issues

### Test Timeout
**Symptom**: Test case reports `status: "failed"` with timeout error

**Solution**: Increase `execution_timeout_seconds` in the test case configuration. Some operations (ETW trace startup) may take longer than expected.

### Unexpected Defender Quarantine
**Symptom**: Defender quarantines a test file during simulation

**Solution**: This may indicate the simulation inadvertently triggered a real detection. **Do not disable Defender**. Review the test case to ensure it uses only inert strings, not executable patterns. Check the quarantined file and restore if it is a legitimate test artifact:
```powershell
Get-MpThreatDetection | Select-Object ThreatID, ActionSuccess, Resources
```

### ETW Provider Not Available
**Symptom**: ETW collector reports provider not found

**Solution**: List available providers:
```powershell
logman query providers | findstr -i "amsi"
logman query providers | findstr -i "antimalware"
```
If the provider is not listed, ETW collection for that source must be marked as unavailable.

## Analysis Issues

### Zero-Denominator Metrics
**Symptom**: Precision, recall, or other metrics report `None`

**Explanation**: This occurs when the denominator is zero (e.g., no positive predictions for precision, no actual positives for recall). This is correct behaviour. Report the metric as "undefined" in results, do not replace with 0 or 1.

### Chart Generation Fails
**Symptom**: matplotlib error when generating figures

**Solution**: Ensure matplotlib is installed:
```powershell
pip install matplotlib
```
If running on a headless server, use the Agg backend:
```python
import matplotlib
matplotlib.use('Agg')
```

## Dashboard Issues

### Dashboard Won't Start
**Symptom**: Flask application fails to start

**Solution**:
```powershell
pip install flask
python -m dashboard.app --port 5000
```
Check that port 5000 is not in use.

### Dashboard Shows Stale Data
**Symptom**: Dashboard does not reflect latest experiment results

**Solution**: The dashboard reads from the results directory. Ensure analysis has been run and results exported. Refresh the browser page.

## General

### Python Import Errors
**Symptom**: `ModuleNotFoundError` when running platform scripts

**Solution**: Ensure you are in the project root and have installed dependencies:
```powershell
cd amsi-research-platform
pip install -r requirements-lock.txt
```

### Git Issues
**Symptom**: Accidentally committed sensitive files

**Solution**: Remove from tracking (do not use `git reset --hard` without confirmation):
```powershell
git rm --cached <file>
```
Add the file pattern to `.gitignore`. Verify no credentials remain in git history.
