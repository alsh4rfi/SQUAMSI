# Experimental Variant Design

## Overview

The variant engine defines five experimental profiles (A-E) that control which simulated behaviors are active during test execution. Each variant produces distinct telemetry signatures for detection research comparison.

**These are behavioral simulation profiles, not actual AMSI bypasses.** All test cases use inert string references and benign operations to generate telemetry patterns that mimic what real bypass activity would produce, without performing any security-impacting operations.

---

## Variant Profiles

### Variant A: Baseline (Benign)

| Property | Value |
|----------|-------|
| Detection Tier | Basic |
| Test Cases | A01-A05 |
| Active Behaviors | benign_commands, normal_process_creation |
| Expected Sources | ScriptBlock-4104, Module-4103 |

**Hypothesis:** Benign PowerShell activity produces normal telemetry without triggering detection rules, establishing the false-positive baseline.

**Controlled Variables:**
- Script content: benign only
- API references: none
- Compilation: no
- Memory API: no

---

### Variant B: String Reference (Keyword Detection)

| Property | Value |
|----------|-------|
| Detection Tier | Basic |
| Test Cases | B01-B05 |
| Active Behaviors | amsi_string_reference, api_name_mention |
| Expected Sources | ScriptBlock-4104, Module-4103, Defender |

**Hypothesis:** Inert string references to AMSI-related API names trigger keyword-based detection rules in ScriptBlock logging and Defender.

**Controlled Variables:**
- Script content: contains API strings
- API references: inert strings only
- Compilation: no
- Memory API: no

---

### Variant C: Type Loading (Process-Chain Detection)

| Property | Value |
|----------|-------|
| Detection Tier | Contextual |
| Test Cases | C01-C05 |
| Active Behaviors | csharp_compilation, add_type_invocation, compiler_process_chain |
| Expected Sources | ScriptBlock-4104, Module-4103, Security-4688, Sysmon |

**Hypothesis:** Add-Type C# compilation triggers process-creation events (Security 4688, Sysmon Event 1) for csc.exe and cvtres.exe, enabling contextual detection through parent-child process chain analysis.

**Controlled Variables:**
- Script content: contains Add-Type
- API references: compilation-related
- Compilation: yes
- Memory API: no

---

### Variant D: Memory API Simulation (Correlated Detection)

| Property | Value |
|----------|-------|
| Detection Tier | Correlated |
| Test Cases | D01-D04 |
| Active Behaviors | memory_api_reference, virtual_protect_mention, process_access_simulation |
| Expected Sources | All 5 sensors |

**Hypothesis:** Inert references to memory protection APIs combined with process context triggers correlated detection across multiple telemetry sources.

**Controlled Variables:**
- Script content: contains memory API references
- API references: memory protection (inert)
- Compilation: no
- Memory API: yes

---

### Variant E: Full Ablation (Combined Behaviors)

| Property | Value |
|----------|-------|
| Detection Tier | Behavioural |
| Test Cases | E01-E04 |
| Active Behaviors | All from B + C + D |
| Expected Sources | All 5 sensors |

**Hypothesis:** With all behavioral indicators active, ablation analysis isolates each sensor's marginal contribution to overall detection.

**Controlled Variables:**
- Script content: all indicators
- API references: all types
- Compilation: yes
- Memory API: yes

---

## Controlled Variable Matrix

| Variable | A | B | C | D | E |
|----------|---|---|---|---|---|
| script_content | benign_only | contains_api_strings | contains_add_type | contains_memory_api_refs | all_indicators |
| api_references | none | inert_strings_only | compilation_related | memory_protection_inert | all_types |
| compilation | No | No | Yes | No | Yes |
| memory_api | No | No | No | Yes | Yes |

## Detection Tier Progression

```
Basic          -> Variant A (baseline), Variant B (keyword)
Contextual     -> Variant C (process chain)
Correlated     -> Variant D (multi-source)
Behavioural    -> Variant E (full ablation)
```

Each tier adds behavioral complexity and engages additional telemetry sources, allowing systematic evaluation of detection capability at each level.

## Implementation

The variant engine is implemented in `src/experiments/variants.py` as the `VariantEngine` class with methods for retrieving profiles, comparing variants, and building detection coverage matrices.
