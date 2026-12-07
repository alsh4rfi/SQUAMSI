# Legacy (retired) code

Kept for the record; not imported by the platform and not run by the test suite.

| Folder | What it was | Why retired (2026-11-23) |
|---|---|---|
| `dashboard_v1/` | Flask dashboard of 2026-11-21: server-rendered tables over a 4-table database | No events, placeholder pages, fabricated Variant Lab content, wrong ground-truth labels. Replaced by `dashboard/` + `arp/`. Audit U-01..U-09, V-03 |
| `variant_engine_v1/` | `variant_engine.py` and its tests: rewrote command strings with Base64 / hex / format-string keyword obfuscation under an "EVASION_VARIANT" profile | Outside the project's stated boundary and never executed or measured. Replaced by `arp/variants.py` (observation-profile emulation). Audit V-01 |
