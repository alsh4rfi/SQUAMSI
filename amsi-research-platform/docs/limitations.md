# Limitations and Threats to Validity

## Experimental Limitations

### 1. Simulated vs. Real Techniques
All suspicious-behaviour experiments use safe simulations that reproduce observable characteristics (string patterns, memory permission calls in isolated processes) without implementing working AMSI bypass patches. Results demonstrate detection framework capability against simulation patterns, not against real bypass execution. This distinction must be stated in all results.

### 2. Single VM Environment
Experiments run on a single Windows 11 VM. Results may not generalise to:
- Different Windows editions or builds
- Systems with different Defender signature versions
- Environments with additional security products
- Domain-joined machines with Group Policy configurations
- Machines under active adversary engagement

### 3. Defender Signature Dependency
Microsoft Defender detections depend on the specific security intelligence version installed at test time. Results are valid for the recorded version and may change with updates.

### 4. Sensor Availability
Not all telemetry sources may be available:
- ETW trace collection requires administrative privileges and may not capture all events
- Sysmon must be separately installed and configured
- Commercial EDR is not available unless authorised access is provided
- Missing sensors are recorded as unavailable, not as evidence of non-detection

### 5. Sample Size
The number of test cases is determined by feasibility, not statistical power analysis. Results should be interpreted as evidence from controlled experiments, not as population-level statistics.

### 6. Synthetic Data
Metric calculations tested with synthetic data demonstrate the analysis pipeline's correctness, not real-world detection performance.

## Threats to Internal Validity

| Threat | Mitigation |
|--------|------------|
| Test contamination | Each test runs in a fresh context with documented prerequisites |
| Observer effect | Collection scripts are passive; experiments do not depend on observation |
| Configuration drift | Environment manifest recorded before and after experiment runs |
| PID reuse | Correlation engine detects PID reuse via image name comparison |
| Clock skew | Timestamps normalised to UTC; skew detection implemented |

## Threats to External Validity

| Threat | Mitigation |
|--------|------------|
| Single OS version | Document exact version; recommend replication on other builds |
| Single Defender version | Record signature version; acknowledge version sensitivity |
| Lab vs. production | Lab conditions do not reproduce production workload noise |
| No real adversary | Simulations approximate technique characteristics; real adversary behaviour may differ |

## Threats to Construct Validity

| Threat | Mitigation |
|--------|------------|
| Ground truth accuracy | Labels are manually assigned based on test design, not post-hoc classification |
| Metric definitions | Standard information-retrieval metrics with documented denominators |
| Detection vs. prevention | We measure detection (event observation), not prevention (blocking execution) |

## Ethical Considerations

- No working bypass code is implemented or distributed
- No testing against third-party or production systems
- Credentials are never stored in code or committed to version control
- Research is conducted under university supervision with documented scope
- AI-use disclosure is prepared for the final report
