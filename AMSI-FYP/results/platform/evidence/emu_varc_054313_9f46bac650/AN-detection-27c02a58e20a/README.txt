Evidence package for emu_varc_054313_9f46bac650, analysis AN-detection-27c02a58e20a
Platform 2.0.0, analysis code 2.0.0

Data provenance: derived
This run is a behavioural emulation derived from recorded telemetry. It is not a lab measurement
and not a bypass. Nothing was executed on any host to produce it.

Verify integrity:   python -m arp verify-package <this directory>
Reproduce scoring:  python -m arp reproduce <this directory>
  (re-scores normalized_events.jsonl with rules/ and compares against outcomes.csv)
