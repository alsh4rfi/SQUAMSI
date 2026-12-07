"""Generate every chart and diagram used in the FYP report.

Charts are computed from results/live/*.json and from the platform figures
recorded in docs/STATISTICAL_VALIDATION.md. Nothing is typed in by hand except
the platform table values, which are quoted from that document.
"""
import glob
import json
import os
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from scipy import stats

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "figures"
LIVE = HERE.parent.parent / "AMSI-FYP" / "results" / "live"
OUT.mkdir(exist_ok=True)

BLUE, ORANGE, AQUA, YELLOW = "#2a78d6", "#eb6834", "#1baf7a", "#eda100"
INK, INK2, MUTED, GRID, AXIS, SURF = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7", "#ffffff"
FILL_B, FILL_O, FILL_A, FILL_N = "#e6f0fc", "#fdeee7", "#e3f6ee", "#f4f3ef"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9.5, "axes.edgecolor": AXIS,
    "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "figure.facecolor": SURF,
    "axes.facecolor": SURF, "savefig.dpi": 200, "savefig.bbox": "tight",
})

ORDER = [
    ("baseline", "Baseline"),
    ("baseline-OpenSession", "Baseline, AmsiOpenSession"),
    ("baseline-Initialize", "Baseline, AmsiInitialize"),
    ("sultan-EncryptedStrings", "Encrypted strings"),
    ("sultan-ArithmeticPatch", "Arithmetic patch"),
    ("sultan-ManualResolve", "Manual resolve"),
    ("sultan-DirectSyscall", "Direct syscall"),
    ("sultan-EncryptedStrings+ArithmeticPatch", "Encrypted + arithmetic"),
    ("sultan-EncryptedStrings+ManualResolve", "Encrypted + manual"),
    ("sultan-DirectSyscall+ManualResolve", "Syscall + manual"),
    ("sultan-full", "Enhanced (all four)"),
    ("sultan-full-OpenSession", "Enhanced, AmsiOpenSession"),
    ("sultan-full-Initialize", "Enhanced, AmsiInitialize"),
]
SOURCES = [("defender", "Defender"), ("sbl", "Script Block\nLogging 4104"),
           ("etw", "Module\nLogging 4103"), ("sysmon", "Sysmon")]


def load():
    runs = defaultdict(list)
    for f in sorted(glob.glob(str(LIVE / "*.json"))):
        d = json.load(open(f, encoding="utf-8-sig"))
        tag = os.path.basename(f).rsplit("_run", 1)[0]
        s = d["detections"]["summary"]
        ts = d["metadata"]["timestamp"]
        # Defender: only alerts raised during this run count (stale history excluded).
        new_def = any(str(a.get("eventId")) in ("1116", "1117") for a in d["detections"].get("defenderAlerts") or [])
        runs[tag].append({
            "defender": bool(new_def), "sbl": bool(s["scriptBlockDetected"]),
            "etw": bool(s["etwDetected"]), "sysmon": bool(s["sysmonDetected"]),
            "bypass": bool(d["functionalTest"]["bypassEffective"]),
            "ms": d["bypassResult"]["durationMs"], "ts": ts,
        })
    return runs


def save(fig, name):
    fig.savefig(OUT / f"{name}.png")
    plt.close(fig)
    print("figure", name)


# ---------------------------------------------------------------- diagrams
def box(ax, x, y, w, h, text, fc=FILL_N, ec=AXIS, fs=9, bold=False, tc=INK):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fc, ec=ec, lw=1.1))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            color=tc, fontweight="bold" if bold else "normal", linespacing=1.35)


def arrow(ax, p, q, text=None, color=INK2, rad=0.0, fs=8, off=(0, 0.12)):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=11, lw=1.1, color=color,
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=2, shrinkB=2))
    if text:
        ax.text((p[0] + q[0]) / 2 + off[0], (p[1] + q[1]) / 2 + off[1], text, ha="center",
                va="center", fontsize=fs, color=INK2)


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def d_amsi_architecture():
    fig, ax = canvas(8.6, 4.3)
    ax.text(1.35, 4.05, "Consumers (script hosts)", ha="center", fontsize=9, color=INK2)
    for i, t in enumerate(["PowerShell", "Windows Script Host\n(VBScript, JScript)", "Office VBA macros", ".NET runtime"]):
        box(ax, 0.2, 3.1 - i * 0.95, 2.3, 0.7, t, fc=FILL_B, ec=BLUE)
    box(ax, 3.4, 0.9, 2.0, 2.6, "amsi.dll\n\nAmsiInitialize\nAmsiOpenSession\nAmsiScanBuffer\nAmsiScanString", fc=FILL_N, bold=False)
    ax.text(4.4, 4.05, "AMSI middleware", ha="center", fontsize=9, color=INK2)
    ax.text(7.25, 4.05, "Providers", ha="center", fontsize=9, color=INK2)
    box(ax, 6.2, 2.3, 2.1, 0.9, "Microsoft Defender\n(MpOav.dll)", fc=FILL_A, ec=AQUA)
    box(ax, 6.2, 1.0, 2.1, 0.9, "Third-party\nantimalware provider", fc=FILL_A, ec=AQUA)
    for i in range(4):
        arrow(ax, (2.5, 3.45 - i * 0.95), (3.4, 2.9 - i * 0.45))
    arrow(ax, (5.4, 2.55), (6.2, 2.75), "scan request", off=(0, 0.2))
    arrow(ax, (6.2, 1.45), (5.4, 1.75), "verdict", off=(0, -0.22))
    ax.text(5.85, 0.42, "Content is submitted after de-obfuscation and before execution.\n"
            "The patching technique studied here alters AmsiScanBuffer\ninside the consumer process.",
            ha="center", fontsize=8.3, color=INK2)
    save(fig, "fig_amsi_architecture")


def d_telemetry_layers():
    fig, ax = canvas(8.6, 4.0)
    box(ax, 0.2, 1.5, 2.2, 1.0, "PowerShell process\nrunning the technique", fc=FILL_N, bold=True)
    rows = [
        ("Script Block Logging\nEvent 4104", "Script text as compiled by the engine", FILL_B, BLUE),
        ("Module Logging\nEvent 4103", "Command invocations, including Add-Type", FILL_B, BLUE),
        ("Sysmon\nEvents 1 and 5", "Child processes: csc.exe, cvtres.exe", FILL_A, AQUA),
        ("Microsoft Defender\nEvents 1116 and 1117", "Real-time verdict on the compiled assembly", FILL_O, ORANGE),
    ]
    for i, (a, b, fc, ec) in enumerate(rows):
        y = 3.1 - i * 0.95
        box(ax, 3.3, y, 2.2, 0.75, a, fc=fc, ec=ec)
        ax.text(5.7, y + 0.375, b, ha="left", va="center", fontsize=8.8, color=INK2)
        arrow(ax, (2.4, 2.0), (3.3, y + 0.375))
    save(fig, "fig_telemetry_layers")


def d_methodology():
    fig, ax = canvas(8.8, 2.6)
    ph = [("Phase 1", "Lab setup,\nbaseline and\ndetection mapping", FILL_B, BLUE),
          ("Phase 2", "Enhanced variant:\ndesign, build,\nre-test", FILL_O, ORANGE),
          ("Phase 3", "Comparative\nevaluation on the\nsame harness", FILL_A, AQUA),
          ("Phase 4", "Detection rules,\nhunting queries,\nreporting", FILL_N, AXIS)]
    for i, (h, t, fc, ec) in enumerate(ph):
        x = 0.2 + i * 2.18
        box(ax, x, 0.75, 1.85, 1.35, t, fc=fc, ec=ec)
        ax.text(x + 0.925, 2.3, h, ha="center", fontsize=9.5, fontweight="bold", color=INK)
        if i < 3:
            arrow(ax, (x + 1.85, 1.42), (x + 2.18, 1.42))
    arrow(ax, (6.74 + 0.9, 0.75), (2.38 + 0.9, 0.75), rad=-0.25)
    ax.text(5.46, 0.02, "findings feed the next iteration", ha="center", fontsize=8, color=INK2)
    save(fig, "fig_methodology")


def d_system_architecture():
    fig, ax = canvas(9.0, 5.0)
    ax.add_patch(FancyBboxPatch((0.15, 2.55), 4.1, 2.3, boxstyle="round,pad=0.02,rounding_size=0.1",
                                fc="#fbfbfa", ec=AXIS, lw=1, ls="--"))
    ax.text(0.3, 4.65, "Isolated lab VM (Windows 11)", fontsize=9, color=INK2, fontweight="bold")
    box(ax, 0.35, 3.55, 1.7, 0.8, "Campaign runner\n13 variants x 3", fc=FILL_N)
    box(ax, 2.35, 3.55, 1.7, 0.8, "Test harness\n(5-step collection)", fc=FILL_B, ec=BLUE)
    box(ax, 0.35, 2.7, 1.7, 0.65, "Technique under test", fc=FILL_O, ec=ORANGE)
    box(ax, 2.35, 2.7, 1.7, 0.65, "Windows event logs", fc=FILL_A, ec=AQUA)
    arrow(ax, (2.05, 3.95), (2.35, 3.95))
    arrow(ax, (2.6, 3.55), (1.6, 3.35))
    arrow(ax, (2.05, 3.02), (2.35, 3.02))
    arrow(ax, (3.2, 3.35), (3.2, 3.55))
    box(ax, 5.0, 3.6, 1.7, 0.75, "Result JSON\n(one per run)", fc=FILL_N)
    arrow(ax, (4.05, 3.95), (5.0, 3.95), "copy out", off=(0, 0.18))
    ax.add_patch(FancyBboxPatch((4.75, 0.2), 4.1, 2.95, boxstyle="round,pad=0.02,rounding_size=0.1",
                                fc="#fbfbfa", ec=AXIS, lw=1, ls="--"))
    ax.text(4.9, 2.95, "Analysis workstation", fontsize=9, color=INK2, fontweight="bold")
    box(ax, 4.95, 1.9, 1.75, 0.8, "Ingest, parse,\nnormalise (arp)", fc=FILL_B, ec=BLUE)
    box(ax, 6.95, 1.9, 1.75, 0.8, "SQLite store\nwith provenance", fc=FILL_N)
    box(ax, 4.95, 0.4, 1.75, 1.1, "Rule engine,\ncorrelation,\nstatistics", fc=FILL_B, ec=BLUE)
    box(ax, 6.95, 0.4, 1.75, 1.1, "Flask API and\ndashboard,\nreports, evidence", fc=FILL_A, ec=AQUA)
    arrow(ax, (5.85, 3.6), (5.85, 2.7))
    arrow(ax, (6.7, 2.3), (6.95, 2.3))
    arrow(ax, (7.8, 1.9), (6.0, 1.5), rad=0.0)
    arrow(ax, (6.7, 0.95), (6.95, 0.95))
    box(ax, 0.35, 0.4, 3.7, 1.1, "Detection content\nSigma (10)   YARA (7)   SIEM correlation (4)", fc=FILL_O, ec=ORANGE)
    arrow(ax, (4.95, 0.95), (4.05, 0.95), "tested\nagainst", off=(0, 0.3))
    save(fig, "fig_system_architecture")


def d_harness_sequence():
    fig, ax = canvas(9.0, 2.2)
    steps = [("1. Snapshot", "Record last\nRecordId per log"), ("2. Execute", "Run one variant,\ntime it"),
             ("3. Wait", "2 s for\nasync events"), ("4. Collect", "Events newer than\nthe snapshot"),
             ("5. Export", "Write JSON\nresult file")]
    for i, (h, t) in enumerate(steps):
        x = 0.15 + i * 1.78
        box(ax, x, 0.35, 1.5, 1.05, t, fc=FILL_B if i != 1 else FILL_O, ec=BLUE if i != 1 else ORANGE, fs=8.6)
        ax.text(x + 0.75, 1.65, h, ha="center", fontsize=9.3, fontweight="bold")
        if i < 4:
            arrow(ax, (x + 1.5, 0.87), (x + 1.78, 0.87))
    save(fig, "fig_harness_sequence")


def d_ablation_design():
    fig, ax = canvas(9.6, 3.9)
    layers = ["Encrypted\nstrings", "Arithmetic\npatch", "Manual\nresolve", "Direct\nsyscall"]
    rows = [("Baseline", [0, 0, 0, 0]), ("Single layer, each alone (x4)", None), ("Encrypted + arithmetic", [1, 1, 0, 0]),
            ("Encrypted + manual", [1, 0, 1, 0]), ("Syscall + manual", [0, 0, 1, 1]), ("Enhanced (all four)", [1, 1, 1, 1])]
    for j, l in enumerate(layers):
        ax.text(3.9 + j * 1.15, 3.55, l, ha="center", va="center", fontsize=8.6, color=INK2)
    for i, (name, mask) in enumerate(rows):
        y = 2.85 - i * 0.5
        ax.text(3.1, y, name, ha="right", va="center", fontsize=9)
        for j in range(4):
            if mask is None:
                on = None
            else:
                on = mask[j]
            fc = ORANGE if on else ("#ffffff" if on == 0 else FILL_O)
            ax.add_patch(FancyBboxPatch((3.9 + j * 1.15 - 0.36, y - 0.16), 0.72, 0.32,
                                        boxstyle="round,pad=0.01,rounding_size=0.05", fc=fc, ec=ORANGE if on != 0 else AXIS, lw=1))
            if mask is None:
                pass
    ax.text(8.75, 2.6, "Baseline and\nenhanced are\nalso run against\nthree target\nfunctions", ha="center", va="top", fontsize=8.3, color=INK2)
    ax.text(4.4, 0.05, "Filled cell: layer enabled.  13 variants in total, 3 runs each, 39 runs.", ha="center", fontsize=8.6, color=INK2)
    save(fig, "fig_ablation_design")


def d_detection_tiers():
    fig, ax = canvas(8.8, 2.9)
    tiers = [("Tier 1\nBasic", "One field,\nkeyword match", "Script Block Logging"),
             ("Tier 2\nContextual", "Several fields,\nprocess context", "4104, 4103, 4688"),
             ("Tier 3\nCorrelated", "Events from two\nsensors, one process", "PowerShell + Sysmon"),
             ("Tier 4\nBehavioural", "Ordered sequence\nwithin a time window", "compile, convert, protect")]
    for i, (h, t, s) in enumerate(tiers):
        x = 0.2 + i * 2.17
        hgt = 0.9 + i * 0.3
        box(ax, x, 0.55, 1.9, hgt, h + "\n" + t, fc=FILL_B, ec=BLUE, fs=8.6)
        ax.text(x + 0.95, 0.28, s, ha="center", fontsize=7.8, color=INK2)
    ax.annotate("", xy=(8.6, 2.6), xytext=(0.3, 2.6), arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1))
    ax.text(4.4, 2.72, "more evidence required, fewer false positives expected", ha="center", fontsize=8.6, color=INK2)
    save(fig, "fig_detection_tiers")


def d_use_cases():
    fig, ax = canvas(8.6, 3.6)
    box(ax, 0.2, 2.2, 1.6, 0.7, "Researcher", fc=FILL_O, ec=ORANGE, bold=True)
    box(ax, 0.2, 0.7, 1.6, 0.7, "Defender /\nSOC analyst", fc=FILL_A, ec=AQUA, bold=True)
    ucs = ["Run a variant campaign on the lab VM", "Ingest run results and verify checksums", "Compare variants in the detection matrix",
           "Inspect the events behind one detection", "Test a rule against labelled events", "Export rules, reports and evidence packages"]
    for i, t in enumerate(ucs):
        y = 3.05 - i * 0.52
        ax.add_patch(FancyBboxPatch((3.0, y - 0.19), 5.2, 0.38, boxstyle="round,pad=0.01,rounding_size=0.19", fc=FILL_N, ec=AXIS, lw=1))
        ax.text(5.6, y, t, ha="center", va="center", fontsize=8.8)
        if i < 4:
            arrow(ax, (1.8, 2.55), (3.0, y))
        if i >= 2:
            arrow(ax, (1.8, 1.05), (3.0, y))
    save(fig, "fig_use_cases")


def d_cold_warm():
    fig, ax = canvas(8.8, 2.9)
    box(ax, 0.2, 1.55, 2.4, 0.95, "First enhanced run\nin the session (cold)\n460 ms", fc=FILL_O, ec=ORANGE)
    box(ax, 3.2, 1.55, 2.4, 0.95, "Add-Type starts csc.exe\nand cvtres.exe;\nscript blocks compiled", fc=FILL_N)
    box(ax, 6.2, 1.55, 2.4, 0.95, "4103, 4104 and Sysmon\nall record the run", fc=FILL_A, ec=AQUA)
    arrow(ax, (2.6, 2.02), (3.2, 2.02))
    arrow(ax, (5.6, 2.02), (6.2, 2.02))
    box(ax, 0.2, 0.2, 2.4, 0.95, "Later enhanced runs\n(warm, 29 of 30)\n4 to 12 ms", fc=FILL_O, ec=ORANGE)
    box(ax, 3.2, 0.2, 2.4, 0.95, "Compiled type already\nloaded; no compiler,\nno new script blocks", fc=FILL_N)
    box(ax, 6.2, 0.2, 2.4, 0.95, "Only the 4103\nAdd-Type record appears", fc=FILL_A, ec=AQUA)
    arrow(ax, (2.6, 0.67), (3.2, 0.67))
    arrow(ax, (5.6, 0.67), (6.2, 0.67))
    save(fig, "fig_cold_warm")


# ------------------------------------------------------------------ charts
def c_heatmap(runs):
    fig, ax = plt.subplots(figsize=(7.4, 5.2))
    cmap = LinearSegmentedColormap.from_list("b", ["#ffffff", "#cde2fb", "#6da7ec", "#1c5cab"])
    data = [[sum(r[k] for r in runs[tag]) for k, _ in SOURCES] for tag, _ in ORDER]
    ax.imshow(data, cmap=cmap, vmin=0, vmax=3, aspect="auto")
    for i, row in enumerate(data):
        for j, v in enumerate(row):
            ax.text(j, i, f"{v}/3", ha="center", va="center", fontsize=9.5, color="#ffffff" if v == 3 else INK)
    ax.set_xticks(range(4), [s for _, s in SOURCES])
    ax.set_yticks(range(len(ORDER)), [n for _, n in ORDER])
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks([x - 0.5 for x in range(1, 4)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(ORDER))], minor=True)
    ax.grid(which="minor", color="#ffffff", lw=2)
    ax.tick_params(which="minor", length=0)
    ax.axhline(2.5, color=INK2, lw=1)
    save(fig, "fig_detection_matrix")


def c_footprint(runs):
    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    names = [n for _, n in ORDER][::-1]
    vals = [sum(r[k] for r in runs[tag] for k, _ in SOURCES) for tag, _ in ORDER][::-1]
    cols = [BLUE if t.startswith("baseline") else ORANGE for t, _ in ORDER][::-1]
    ax.barh(names, vals, color=cols, height=0.62)
    for y, v in enumerate(vals):
        ax.text(v + 0.15, y, f"{v}/12", va="center", fontsize=9, color=INK)
    ax.set_xlim(0, 12.9)
    ax.set_xlabel("Source-run detections out of 12 (4 sources x 3 runs)")
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=ORANGE)],
              labels=["Baseline technique", "Enhanced-mode variants"], frameon=False, loc="lower right")
    save(fig, "fig_footprint")


def c_source_rates(runs):
    base = [r for t in ("baseline", "baseline-OpenSession", "baseline-Initialize") for r in runs[t]]
    enh = [r for t in ("sultan-full", "sultan-full-OpenSession", "sultan-full-Initialize") for r in runs[t]]
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    for off, grp, col, lab in ((-0.19, base, BLUE, "Baseline (n = 9)"), (0.19, enh, ORANGE, "Enhanced, all four layers (n = 9)")):
        for j, (k, _) in enumerate(SOURCES):
            x = sum(r[k] for r in grp)
            ci = stats.binomtest(x, len(grp)).proportion_ci(method="exact")
            p = x / len(grp) * 100
            ax.bar(j + off, p, width=0.34, color=col, label=lab if j == 0 else None)
            ax.errorbar(j + off, p, yerr=[[p - ci.low * 100], [ci.high * 100 - p]], color=INK2, lw=1, capsize=3)
            ax.text(j + off + 0.04, max(p, 0) + 3, f"{x}/9", ha="left", fontsize=8.5, color=INK)
    ax.set_xticks(range(4), [s.replace("\n", " ") for _, s in SOURCES], fontsize=7.8)
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Runs with a detection (%)")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.14), ncol=2)
    save(fig, "fig_source_rates")


def c_durations(runs):
    fig, ax = plt.subplots(figsize=(7.4, 3.9))
    seq = sorted(((r["ts"], t, r) for t, rs in runs.items() for r in rs))
    for i, (_, t, r) in enumerate(seq, 1):
        ax.scatter(i, r["ms"], s=34, color=BLUE if t.startswith("baseline") else ORANGE,
                   edgecolor="#ffffff", linewidth=0.8, zorder=3)
    ax.set_yscale("log")
    ax.set_xlabel("Run, in the order executed (23 November 2026)")
    ax.set_ylabel("Execution time (ms, log scale)")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.annotate("first enhanced run:\ncompiler invoked (460 ms)", xy=(4, 460), xytext=(8.5, 150), fontsize=8.5, color=INK2,
                arrowprops=dict(arrowstyle="-", color=MUTED, lw=0.8))
    ax.annotate("later enhanced runs: 4 to 12 ms,\nno compiler process", xy=(20, 4.3), xytext=(12, 20), fontsize=8.5, color=INK2,
                arrowprops=dict(arrowstyle="-", color=MUTED, lw=0.8))
    ax.legend(handles=[plt.Line2D([], [], marker="o", ls="", color=BLUE), plt.Line2D([], [], marker="o", ls="", color=ORANGE)],
              labels=["Baseline runs", "Enhanced-mode runs"], frameon=False, loc="center right")
    save(fig, "fig_durations")


def c_cold_sources(runs):
    seq = sorted(((r["ts"], t, r) for t, rs in runs.items() for r in rs if t.startswith("sultan")))
    cold, warm = seq[0][2], [x[2] for x in seq[1:]]
    base = [r for t, rs in runs.items() if t.startswith("baseline") for r in rs]
    groups = [("Baseline\n(9 runs)", [sum(r[k] for r in base) / len(base) * 100 for k, _ in SOURCES]),
              ("Enhanced, cold start\n(1 run)", [100.0 * cold[k] for k, _ in SOURCES]),
              ("Enhanced, warm session\n(29 runs)", [sum(r[k] for r in warm) / len(warm) * 100 for k, _ in SOURCES])]
    fig, ax = plt.subplots(figsize=(7.4, 3.7))
    cols = [BLUE, ORANGE, AQUA, YELLOW]
    for j, ((k, lab), c) in enumerate(zip(SOURCES, cols)):
        ax.bar([g + (j - 1.5) * 0.19 for g in range(3)], [g[1][j] for g in groups], width=0.17, color=c, label=lab.replace("\n", " "))
    ax.set_xticks(range(3), [g[0] for g in groups])
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 105)
    ax.set_ylabel("Runs with a detection (%)")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.16), fontsize=8.3)
    save(fig, "fig_cold_sources")


def c_platform_tiers():
    tiers = ["Tier 1\nBasic", "Tier 2\nContextual", "Tier 3\nCorrelated", "Tier 4\nBehavioural"]
    tp, fp, tn, fn = [1, 1, 1, 1], [1, 1, 0, 0], [4, 4, 5, 5], [3, 3, 3, 3]
    fig, ax = plt.subplots(figsize=(6.8, 3.7))
    bottom = [0] * 4
    for vals, col, lab in ((tp, BLUE, "True positive"), (fn, "#b7d3f6", "False negative"), (fp, ORANGE, "False positive"), (tn, "#d9d8d2", "True negative")):
        ax.bar(tiers, vals, bottom=bottom, color=col, width=0.5, label=lab, edgecolor="#ffffff", linewidth=2)
        for i, v in enumerate(vals):
            if v:
                ax.text(i, bottom[i] + v / 2, str(v), ha="center", va="center", fontsize=9, color="#ffffff" if col in (BLUE, ORANGE) else INK)
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_ylabel("Evaluable executions (n = 9)")
    ax.set_ylim(0, 10)
    ax.tick_params(axis="x", length=0)
    ax.legend(frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.15), fontsize=8.5)
    save(fig, "fig_platform_tiers")


def c_platform_ablation():
    fig, ax = plt.subplots(figsize=(6.6, 2.9))
    names = ["Script Block Logging 4104", "Security 4688", "Sysmon", "Module Logging 4103"]
    vals = [0, 2, 4, 5]
    ax.barh(names, vals, color=BLUE, height=0.55)
    for y, v in enumerate(vals):
        ax.text(v + 0.1, y, str(v), va="center", fontsize=9)
    ax.set_xlim(0, 9.6)
    ax.set_xlabel("Rule detections lost when the sensor is withheld (of 9, Run 3)")
    ax.xaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    save(fig, "fig_platform_ablation")


def c_platform_events():
    fig, ax = plt.subplots(figsize=(6.4, 3.3))
    runs_ = ["Run 1\n05:19", "Run 2\n05:35", "Run 3\n05:43"]
    parts = [("PowerShell 4104", [3, 4, 4], BLUE), ("PowerShell 4103", [2, 2, 2], "#86b6ef"), ("PowerShell classic 800 / 4100", [4, 3, 3], "#d9d8d2"),
             ("Security 4688", [0, 6, 6], ORANGE), ("Sysmon 1 and 5", [0, 0, 11], AQUA)]
    bottom = [0, 0, 0]
    for lab, vals, col in parts:
        ax.bar(runs_, vals, bottom=bottom, color=col, width=0.5, label=lab, edgecolor="#ffffff", linewidth=2)
        bottom = [b + v for b, v in zip(bottom, vals)]
    for i, b in enumerate(bottom):
        ax.text(i, b + 0.5, str(b), ha="center", fontsize=9.5)
    ax.set_ylabel("Unique observed records")
    ax.set_ylim(0, 31)
    ax.tick_params(axis="x", length=0)
    ax.legend(frameon=False, fontsize=8.3, loc="upper left")
    save(fig, "fig_platform_events")


if __name__ == "__main__":
    R = load()
    assert sum(len(v) for v in R.values()) == 39
    for f in (d_amsi_architecture, d_telemetry_layers, d_methodology, d_system_architecture, d_harness_sequence,
              d_ablation_design, d_detection_tiers, d_use_cases, d_cold_warm, c_platform_tiers, c_platform_ablation, c_platform_events):
        f()
    for f in (c_heatmap, c_footprint, c_source_rates, c_durations, c_cold_sources):
        f(R)
    # numbers quoted in the report text
    summary = {t: {k: sum(r[k] for r in rs) for k in ("defender", "sbl", "etw", "sysmon", "bypass")} for t, rs in R.items()}
    json.dump(summary, open(HERE / "live_summary.json", "w"), indent=1)
    for t, _ in ORDER:
        print(f"{t:42s}", summary[t])
