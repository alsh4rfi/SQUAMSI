"""
Analyze live VM test results and produce the empirical detection matrix.
Accounts for stale Defender alerts (Get-MpThreatDetection returns historical data).
"""

import json
import os
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

LIVE_DIR = Path(__file__).parent.parent / "results" / "live"


def parse_ts(ts_str):
    """Parse ISO timestamp with timezone offset."""
    if not ts_str:
        return None
    try:
        # Handle Windows timezone format like "2026-11-23T00:14:34.1570000-08:00"
        return datetime.fromisoformat(ts_str)
    except (ValueError, TypeError):
        return None


def is_stale_defender_alert(alert, run_timestamp, threshold_seconds=30):
    """Check if a Defender alert predates the test run (stale from earlier runs)."""
    alert_ts = parse_ts(alert.get("timestamp"))
    run_ts = parse_ts(run_timestamp)
    if not alert_ts or not run_ts:
        return False
    # Remove timezone info for comparison if needed
    try:
        delta = (run_ts - alert_ts).total_seconds()
        return delta > threshold_seconds  # Alert is older than threshold before run
    except TypeError:
        return False


def analyze_result(filepath):
    """Analyze a single result file."""
    with open(filepath, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    meta = data.get("metadata", {})
    det = data.get("detections", {})
    summary = det.get("summary", {})
    bypass = data.get("bypassResult", {})
    func_test = data.get("functionalTest", {})

    run_ts = meta.get("timestamp")

    # Corrected Defender detection: exclude stale alerts
    defender_alerts = det.get("defenderAlerts", [])
    fresh_defender_alerts = []
    stale_defender_alerts = []
    for alert in defender_alerts:
        if is_stale_defender_alert(alert, run_ts):
            stale_defender_alerts.append(alert)
        else:
            fresh_defender_alerts.append(alert)

    # Also check: Event 1116/1117 alerts (these are properly filtered by RecordId in harness)
    event_based_alerts = [a for a in defender_alerts if "eventId" in a and a["eventId"] in (1116, 1117)]
    mp_threat_alerts = [a for a in defender_alerts if a.get("source") == "MpThreatDetection"]

    corrected_defender = len(fresh_defender_alerts) > 0 or len(event_based_alerts) > 0

    # SBL: check if any script block had content match
    sbl_logs = det.get("scriptBlockLogs", [])
    sbl_matched = any(log.get("contentMatch") for log in sbl_logs)

    return {
        "file": filepath.name,
        "variant": meta.get("variant", "unknown"),
        "target": meta.get("target", "AmsiScanBuffer"),
        "mode": meta.get("mode", "unknown"),
        "layers": meta.get("layers", []),
        "run_label": meta.get("runLabel", ""),
        "timestamp": run_ts,
        "bypass_success": bypass.get("success", False),
        "bypass_effective": func_test.get("bypassEffective", False),
        "duration_ms": bypass.get("durationMs", 0),
        # Raw detection summary
        "raw_defender": summary.get("defenderDetected", False),
        "raw_sbl": summary.get("scriptBlockDetected", False),
        "raw_etw": summary.get("etwDetected", False),
        "raw_sysmon": summary.get("sysmonDetected", False),
        "raw_total": summary.get("totalDetections", 0),
        # Corrected detection (accounting for stale alerts)
        "corrected_defender": corrected_defender,
        "corrected_sbl": sbl_matched,
        "corrected_etw": summary.get("etwDetected", False),
        "corrected_sysmon": summary.get("sysmonDetected", False),
        # Alert details
        "fresh_defender_count": len(fresh_defender_alerts),
        "stale_defender_count": len(stale_defender_alerts),
        "event_1116_1117_count": len(event_based_alerts),
        "mp_threat_count": len(mp_threat_alerts),
        "sbl_log_count": len(sbl_logs),
        "sbl_match_count": sum(1 for l in sbl_logs if l.get("contentMatch")),
        "etw_event_count": len(det.get("etwEvents", [])),
        "sysmon_event_count": len(det.get("sysmonEvents", [])),
    }


def main():
    results = []
    for f in sorted(LIVE_DIR.glob("*.json")):
        try:
            results.append(analyze_result(f))
        except Exception as e:
            print(f"  ERROR reading {f.name}: {e}")

    if not results:
        print("No live results found!")
        return

    print(f"Analyzed {len(results)} live result files\n")

    # Group by variant
    by_variant = defaultdict(list)
    for r in results:
        by_variant[r["variant"]].append(r)

    # Variant order
    variant_order = [
        "baseline", "sultan-EncryptedStrings", "sultan-ArithmeticPatch",
        "sultan-ManualResolve", "sultan-DirectSyscall",
        "sultan-EncryptedStrings+ArithmeticPatch", "sultan-EncryptedStrings+ManualResolve",
        "sultan-DirectSyscall+ManualResolve", "sultan-full",
    ]

    # ========================================================================
    # RAW DETECTION MATRIX
    # ========================================================================
    print("=" * 90)
    print("RAW DETECTION MATRIX (as reported by harness)")
    print("=" * 90)
    print(f"{'Variant':<45} {'Runs':>4} {'Bypass':>6} {'Defend':>7} {'SBL':>5} {'ETW':>5} {'Sysmon':>6} {'Total':>6}")
    print("-" * 90)

    for v in variant_order:
        runs = by_variant.get(v, [])
        if not runs:
            continue
        n = len(runs)
        bypass_ok = sum(1 for r in runs if r["bypass_success"])
        def_det = sum(1 for r in runs if r["raw_defender"])
        sbl_det = sum(1 for r in runs if r["raw_sbl"])
        etw_det = sum(1 for r in runs if r["raw_etw"])
        sys_det = sum(1 for r in runs if r["raw_sysmon"])
        total = def_det + sbl_det + etw_det + sys_det
        print(f"{v:<45} {n:>4} {bypass_ok:>3}/{n:<2} {def_det:>3}/{n:<3} {sbl_det:>2}/{n:<2} {etw_det:>2}/{n:<2} {sys_det:>3}/{n:<2} {total:>3}/{n*4}")

    # ========================================================================
    # CORRECTED DETECTION MATRIX
    # ========================================================================
    print()
    print("=" * 90)
    print("CORRECTED DETECTION MATRIX (stale Defender alerts excluded)")
    print("=" * 90)
    print(f"{'Variant':<45} {'Runs':>4} {'Bypass':>6} {'Defend':>7} {'SBL':>5} {'ETW':>5} {'Sysmon':>6} {'Score':>6}")
    print("-" * 90)

    for v in variant_order:
        runs = by_variant.get(v, [])
        if not runs:
            continue
        n = len(runs)
        bypass_ok = sum(1 for r in runs if r["bypass_success"])
        def_det = sum(1 for r in runs if r["corrected_defender"])
        sbl_det = sum(1 for r in runs if r["corrected_sbl"])
        etw_det = sum(1 for r in runs if r["corrected_etw"])
        sys_det = sum(1 for r in runs if r["corrected_sysmon"])
        total = def_det + sbl_det + etw_det + sys_det
        print(f"{v:<45} {n:>4} {bypass_ok:>3}/{n:<2} {def_det:>3}/{n:<3} {sbl_det:>2}/{n:<2} {etw_det:>2}/{n:<2} {sys_det:>3}/{n:<2} {total:>3}/{n*4}")

    # ========================================================================
    # EMPIRICAL REDUCTION SUMMARY
    # ========================================================================
    print()
    print("=" * 90)
    print("EMPIRICAL DETECTION FOOTPRINT REDUCTION")
    print("=" * 90)

    baseline_runs = by_variant.get("baseline", [])
    sultan_runs = by_variant.get("sultan-full", [])

    if baseline_runs and sultan_runs:
        bn = len(baseline_runs)
        sn = len(sultan_runs)

        b_sources = {
            "Defender": sum(1 for r in baseline_runs if r["corrected_defender"]),
            "SBL": sum(1 for r in baseline_runs if r["corrected_sbl"]),
            "ETW": sum(1 for r in baseline_runs if r["corrected_etw"]),
            "Sysmon": sum(1 for r in baseline_runs if r["corrected_sysmon"]),
        }
        s_sources = {
            "Defender": sum(1 for r in sultan_runs if r["corrected_defender"]),
            "SBL": sum(1 for r in sultan_runs if r["corrected_sbl"]),
            "ETW": sum(1 for r in sultan_runs if r["corrected_etw"]),
            "Sysmon": sum(1 for r in sultan_runs if r["corrected_sysmon"]),
        }

        b_bypass = sum(1 for r in baseline_runs if r["bypass_success"])
        s_bypass = sum(1 for r in sultan_runs if r["bypass_success"])

        print(f"\n  Baseline ({bn} runs):")
        print(f"    Bypass success:  {b_bypass}/{bn} ({b_bypass/bn*100:.0f}%)")
        for src, cnt in b_sources.items():
            print(f"    {src:<15}: {cnt}/{bn} detected ({cnt/bn*100:.0f}%)")
        b_total = sum(b_sources.values())
        print(f"    Total score:     {b_total}/{bn*4} ({b_total/(bn*4)*100:.0f}%)")

        print(f"\n  SQUAMSI Full ({sn} runs):")
        print(f"    Bypass success:  {s_bypass}/{sn} ({s_bypass/sn*100:.0f}%)")
        for src, cnt in s_sources.items():
            status = "REDUCED" if cnt < b_sources.get(src, 0) else "SAME" if cnt == b_sources.get(src, 0) else "INCREASED"
            print(f"    {src:<15}: {cnt}/{sn} detected ({cnt/sn*100:.0f}%) [{status}]")
        s_total = sum(s_sources.values())
        print(f"    Total score:     {s_total}/{sn*4} ({s_total/(sn*4)*100:.0f}%)")

        reduction = b_total - s_total
        reduction_pct = reduction / b_total * 100 if b_total > 0 else 0
        print(f"\n  >>> Detection footprint reduction: {b_total} -> {s_total} ({reduction_pct:.0f}% reduction)")
        print(f"  >>> Bypass effectiveness improvement: {b_bypass/bn*100:.0f}% -> {s_bypass/sn*100:.0f}%")

    # ========================================================================
    # PER-LAYER ABLATION ANALYSIS
    # ========================================================================
    print()
    print("=" * 90)
    print("ABLATION ANALYSIS: Per-Layer Detection Impact")
    print("=" * 90)

    single_layer_variants = [
        ("sultan-EncryptedStrings", "Encrypted Strings"),
        ("sultan-ArithmeticPatch", "Arithmetic Patch"),
        ("sultan-ManualResolve", "Manual PE Resolve"),
        ("sultan-DirectSyscall", "Direct Syscall"),
    ]

    for variant_key, label in single_layer_variants:
        runs = by_variant.get(variant_key, [])
        if not runs:
            continue
        n = len(runs)
        def_det = sum(1 for r in runs if r["corrected_defender"])
        sbl_det = sum(1 for r in runs if r["corrected_sbl"])
        etw_det = sum(1 for r in runs if r["corrected_etw"])
        sys_det = sum(1 for r in runs if r["corrected_sysmon"])

        changes = []
        if baseline_runs:
            b_def = sum(1 for r in baseline_runs if r["corrected_defender"]) / len(baseline_runs)
            b_sbl = sum(1 for r in baseline_runs if r["corrected_sbl"]) / len(baseline_runs)
            b_etw = sum(1 for r in baseline_runs if r["corrected_etw"]) / len(baseline_runs)
            b_sys = sum(1 for r in baseline_runs if r["corrected_sysmon"]) / len(baseline_runs)

            if def_det/n < b_def: changes.append("Defender REDUCED")
            if sbl_det/n < b_sbl: changes.append("SBL REDUCED")
            if etw_det/n < b_etw: changes.append("ETW REDUCED")
            if sys_det/n < b_sys: changes.append("Sysmon REDUCED")

        impact = ", ".join(changes) if changes else "No detection reduction"
        print(f"\n  {label}:")
        print(f"    Defender={def_det}/{n}  SBL={sbl_det}/{n}  ETW={etw_det}/{n}  Sysmon={sys_det}/{n}")
        print(f"    Impact vs baseline: {impact}")


if __name__ == "__main__":
    main()
