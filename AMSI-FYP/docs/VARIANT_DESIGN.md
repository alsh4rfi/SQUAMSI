# Variant Design

## 1. Scope

The proposal's Objectives 4 and 5 call for an enhanced bypass variant with a reduced detection footprint. This platform does not build one. It builds **observation profiles**: documented transformations of recorded lab telemetry, scored by the same detection engine as the lab run.

| A profile does | A profile never does |
|---|---|
| Remove a sensor's events from the detector's input | Execute anything on any host |
| Withhold script text from content sensors | Produce, alter or encode a command or script |
| Shift process-event timestamps | Change how a security control behaves |
| Relabel the host process name on derived events | Claim that a technique evades a product |
| Add a labelled synthetic record | |
| Select the correlation strategy | |

The question a profile answers is: *how does the measured detection footprint change when the evidence available to the detector changes in this specific way?* It does not answer whether any real technique would evade Microsoft Defender. **This substitution needs the supervisor's approval and must be stated in the report.**

The previous `variant_engine.py`, which rewrote command strings with Base64, hex and format-string keyword obfuscation, is retired to `legacy/variant_engine_v1/` (audit V-01).

## 2. Variables

Only these parameters exist; anything else is rejected by `validate_variables`.

| Variable | Values | Effect |
|---|---|---|
| `script_content` | recorded · withheld | Whether script text reaches the detector |
| `content_withheld_sensors` | ps_4104, ps_4103, ps_aux | Which sensors lose their text |
| `sensors_unavailable` | ps_4104, ps_4103, sec_4688, sysmon, ps_aux | Sensors treated as not collected |
| `timing_profile` | recorded · stretched | Whether process-sensor times are shifted |
| `timing_offset_s` | 0, 5, 15, 45, 120 | Size of the shift |
| `event_sequence` | recorded · process_first | Direction of the shift |
| `process_context` | recorded · relabelled | `powershell.exe` → `research-host.exe` on derived process events |
| `include_synthetic` | false · true | Add one labelled synthetic record to B01 |
| `correlation_strategy` | standard · enhanced | Sysmon only, or Sysmon and Security 4688 |

## 3. Profiles

| ID | Name | Variables changed | Hypothesis |
|---|---|---|---|
| BASELINE | Lab measurement | — (the lab run itself) | B02 is detected at every tier; inert-string scenarios produce no observable and are not detected |
| VAR-A | Baseline Behaviour | none (identity replay) | Replay with no transformation reproduces every baseline outcome. **Emulator fidelity control** |
| VAR-B | Reduced Script Visibility | content withheld on all content sensors | Content rules cannot be evaluated, and process-level telemetry alone does not separate B02 from its benign control A04 |
| VAR-C | Reduced Telemetry Availability | Sysmon unavailable | Content detections unchanged; the standard cross-sensor rule becomes unevaluable. Missing telemetry, not reduced detection |
| VAR-D | Contextual Behaviour Profile | +45 s shift, relabelled host, one synthetic record | Moving process evidence outside the window, and separately changing the process context, each removes the correlated and behavioural detections; the content-context rule is unchanged |
| VAR-E | Enhanced Correlation Profile | Sysmon unavailable, enhanced strategy | Accepting Security 4688 recovers the cross-sensor detection of B02 without a false positive on the controls |

Each profile also records: description, expected telemetry, safety classification, execution status, and evidence location (shown in the Variant Laboratory).

## 4. Rules that keep the comparison honest

1. A removed sensor produces `missing` outcomes. Never `not_detected`.
2. Withheld content makes content rules `missing`.
3. Derived events are labelled `derived` and point to the observed event they came from. No emulated event is ever labelled `observed`.
4. The reference run's own synthetic record is not replayed; a synthetic record a profile adds is labelled, and detections resting only on it are `synthetic_only`.
5. Cells resting on synthetic records are never compared between profiles.
6. Emulated runs are immutable. The run id is a hash of profile, reference run and variables; the same request returns the same run.
7. Changing a variable from a profile's default marks the run *custom*; the predefined hypothesis test does not apply and the verdict is `inconclusive`.
8. Where a profile changes two things (VAR-D), each is also scored alone and reported.

## 5. Hypothesis verdicts

Each default profile has a predicate over stored outcomes (`arp/variants.py::evaluate_hypothesis`). The verdict — supported, rejected or inconclusive — is stored with the facts used. A verdict is a **descriptive** statement about ten replayed executions from one lab run. It is not a statistical inference.

## 6. Results against Run 3 (2026-11-23)

Ten paired executions: 5 simulated-indicator (one of them synthetic-only), 5 benign.

| Profile | Events | Rule detections | Tier 1 | Tier 2 | Tier 3 | Tier 4 | Verdict |
|---|---|---|---|---|---|---|---|
| BASELINE | 23 | 9 | TP 1 · FP 1 | TP 1 · FP 1 | TP 1 · FP 0 | TP 1 · FP 0 | measured |
| VAR-A | 23 | 9 | same | same | same | same | supported |
| VAR-B | 23 | 4 | missing | TP 1 · FP 1 | missing | missing | supported |
| VAR-C | 12 | 5 | same | same | missing | missing | supported |
| VAR-D | 23 | 3 | TP 1 · FP 1 | TP 1 · FP 0 | TP 0 (rules ran) | TP 0 (rules ran) | supported |
| VAR-E | 12 | 7 | same | same | TP 1 · FP 0 | TP 1 · FP 0 | supported |

Reading the table:

- **VAR-B.** With script text gone, the only rule left is "PowerShell started the C# compiler", which fires on the benign control exactly as on the simulation.
- **VAR-C vs VAR-E.** Same input; the only difference is the correlation strategy. Standard: unevaluable. Enhanced: B02 detected, controls clean.
- **VAR-D.** The only profile where detections are lost while the rules could still be evaluated. Both single-factor checks remove the Tier 3 and 4 detections on their own.
- **Event volume** falls by 11 in VAR-C and VAR-E. In VAR-E detection at Tier 3 and 4 is unchanged. Volume is not a detection measure.

Paired McNemar tests against the baseline return `insufficient_data` for every profile: at most one discordant pair exists, and six are needed to reach α = 0.05.

## 7. What this does and does not establish

Within the dataset: detection of the simulated protection-change scenario depends on script-content telemetry; process telemetry alone cannot separate it from benign compilation; a correlation rule tied to one process sensor fails silently when that sensor is absent, and accepting a second process source removes that dependency; and correlation is sensitive to the time span and to the process name it keys on.

Not established: anything about a real bypass, about Defender or any EDR, or about generalisation beyond one host and one session. n = 4 evaluable simulated-indicator executions per profile.
