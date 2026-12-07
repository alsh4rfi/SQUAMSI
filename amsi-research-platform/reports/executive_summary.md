# Executive Summary

## Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

**Team:** Abdullah Al-Sharafi (135631), Mohammed Al Harthy (138970), Qusay Alshueili (136722), Ibrahim Al Toubi (139337)
**Supervisor:** Dr. Shadha Al Amri | **Department of Computer Science, Sultan Qaboos University** | **COMP5900 -- Fall 2026**

---

### Problem Statement

The Windows Antimalware Scan Interface (AMSI) is a critical security boundary that intercepts and inspects script-based content before execution, yet AmsiScanBuffer memory patching bypasses can silently disable it. There is no systematic, empirical evaluation of how well current-generation Windows telemetry sensors detect the artifacts produced by these bypass techniques, leaving defenders without evidence-based guidance for sensor deployment.

### Methodology

We constructed an isolated Windows 11 laboratory environment instrumented with five independent telemetry sensors: PowerShell ScriptBlock Logging (Event ID 4104), Module Logging (Event ID 4103), Windows Security Auditing (Event ID 4688), Sysmon, and Microsoft Defender. A suite of 23 test cases organized into five groups (Baseline, Suspicious Simulation, Sensor Comparison, Detection Logic, and Ablation) was executed across three independent runs to measure each sensor's detection capability against AMSI-related activities under controlled, safe conditions (no actual bypass was performed). Results were analyzed using chi-squared tests, Fisher exact tests, Cochran's Q for cross-run consistency, ablation contribution analysis, and multi-source correlation via Jaccard similarity.

### Key Findings

- **100% test pass rate** across all 23 test cases over 3 independent runs, with perfect cross-run reproducibility (Cochran's Q = 0, p = 1.0).
- **ScriptBlock Logging (4104)** was the most broadly triggered sensor, detecting activity in 10 of 23 tests across baseline and suspicious categories.
- **Sysmon** provided the highest event volume per detection (up to 4 events per test) and was the dominant contributor in the ablation study (66.67% of isolated detections).
- **Security Auditing (4688)** contributed the remaining 33.33% of ablation detections, confirming its role as a corroborative channel.
- **Module Logging (4103)** was specifically valuable for capturing Add-Type invocations with full C# source code.
- **Defender** produced zero detection events across all tests, consistent with the simulation-only design (no actual malware signatures triggered).
- **Multi-source detection probability** P(detection | all sensors active) = 0.770, demonstrating that sensor fusion significantly outperforms any individual source.
- Four Sigma detection rules were authored and validated against Run 3 telemetry.

### Significance

This research provides the first systematic, sensor-by-sensor empirical evaluation of Windows telemetry coverage for AMSI bypass-related artifacts, delivering actionable guidance for enterprise detection engineering. The detection matrix, Sigma rules, and ablation methodology form a reusable framework that organizations can adapt to evaluate their own sensor deployments.

### Future Work

The framework will be extended to include actual AmsiScanBuffer patching variants (under appropriate ethical controls) to measure detection footprint reduction across bypass techniques. Additionally, SIEM-native rule conversion (Splunk SPL, Elastic Query DSL) and integration with Microsoft Sentinel KQL hunting queries will be completed to provide turnkey detection content for operational security teams.
