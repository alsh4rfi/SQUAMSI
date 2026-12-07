# Experiment Execution Protocol

## Pre-Experiment Checklist

- [ ] Preflight script has been run and results saved
- [ ] Required logging is enabled (Script Block, Module, Sysmon, Defender)
- [ ] Environment manifest is current (re-run if configuration changed)
- [ ] Baseline snapshot taken (if supported)
- [ ] Test matrix reviewed: know which tests to run
- [ ] Evidence directory is empty or previous results archived
- [ ] Clock synchronisation verified

## Execution Steps

### 1. Start a New Run

```powershell
python -m src.experiments.runner --config config/experiments.yaml --run-id "run-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
```

The runner will:
1. Load the experiment configuration
2. Verify prerequisites for each test case
3. Execute tests in declared order
4. Collect telemetry after each test
5. Record results with timestamps

### 2. Run Baseline Controls (Group A)

Execute benign workloads first to establish normal telemetry:

```powershell
python -m src.experiments.runner --group A --run-id "run-baseline-001"
```

Verify: Event 4104 entries at information level; no Defender alerts; Sysmon process-create events for expected executables.

### 3. Run Suspicious-Behaviour Simulations (Group B)

```powershell
python -m src.experiments.runner --group B --run-id "run-simulation-001"
```

After each SIM-* test:
- Check PowerShell operational log for Event 4104 at warning level
- Check Sysmon for process-access events (Event 10) if applicable
- Check Defender for detection events (Event 1116) if triggered
- Record which sensors observed the simulation

### 4. Collect Telemetry

```powershell
python -m src.collectors.collect_all --run-id "run-simulation-001" --output data/
```

### 5. Run Detection Rules

```powershell
python -m src.detections.evaluate --rules detection-rules/sigma/ --events data/run-simulation-001/
```

### 6. Run Analysis

```powershell
python -m src.analysis.run_analysis --run-id "run-simulation-001" --output results/
```

### 7. Repeat for Groups C, D, E

Follow the same collect → detect → analyse cycle for each group.

## Post-Experiment

- [ ] All result files saved with checksums
- [ ] Run metadata recorded in SQLite database
- [ ] Evidence files are not overwritten
- [ ] Cleanup procedure executed for each test case
- [ ] Environment manifest re-checked for any state drift

## Safety Rules During Execution

1. **Never** run a test with `safety_classification` other than `safe-simulation` without team review
2. **Never** disable Defender or firewall to make a test pass
3. **Stop immediately** if unexpected behaviour is observed (e.g., real Defender quarantine of non-test files)
4. Record any deviations from the plan in the run log
