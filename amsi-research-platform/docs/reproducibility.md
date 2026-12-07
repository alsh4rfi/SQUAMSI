# Reproducibility Checklist

## Before Running Experiments

- [ ] Environment manifest saved (`results/preflight_<timestamp>.json`)
- [ ] OS version, build, and edition recorded
- [ ] Defender status and signature version recorded
- [ ] PowerShell version recorded
- [ ] Script Block Logging enabled and verified
- [ ] Module Logging enabled and verified
- [ ] Sysmon installed, version recorded, configuration documented
- [ ] ETW provider availability documented
- [ ] Firewall configuration documented
- [ ] Clock synchronised and verified
- [ ] Python version and dependency versions recorded (`requirements-lock.txt`)
- [ ] Project commit hash recorded (if using git)

## During Experiments

- [ ] Each run has a unique `run_id` with timestamp
- [ ] Start and end times recorded for each run
- [ ] Test case version recorded
- [ ] Detection rule version recorded
- [ ] Sensor availability confirmed at start of run
- [ ] Collection status recorded for each event source
- [ ] Any deviations from protocol documented in run log
- [ ] Random seeds documented for any randomised components

## After Experiments

- [ ] Evidence files saved with SHA-256 checksums
- [ ] Raw evidence separated from derived results
- [ ] Environment manifest re-checked for state drift
- [ ] Run metadata stored in SQLite database
- [ ] Charts regenerated from saved data (verify reproducibility)
- [ ] No evidence files overwritten

## For Replication

To reproduce this project's results:

1. Provision a Windows 11 VM (document exact build number)
2. Install dependencies per `requirements-lock.txt`
3. Run `scripts/preflight/preflight_check.ps1` and compare with our environment manifest
4. Enable logging per `docs/lab_setup.md`
5. Install Sysmon with documented configuration
6. Execute experiments per `docs/experiment_protocol.md`
7. Run analysis per `docs/experiment_protocol.md` Step 6
8. Compare metrics with our published results

## Known Non-Reproducible Elements

| Element | Reason | Mitigation |
|---------|--------|------------|
| Defender signature version | Updates continuously | Record version; note that results are version-specific |
| ETW trace timing | OS scheduling non-determinism | Report timing ranges, not exact values |
| Event record IDs | Assigned by Windows sequentially | Do not rely on specific record IDs |
| Process IDs | Assigned by OS | Use correlation, not fixed PID matching |
