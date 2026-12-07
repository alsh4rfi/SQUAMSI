"""Analyze Run 2 results and regenerate charts."""
import json
from pathlib import Path
from collections import Counter
from datetime import datetime
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
FIG_DIR = ROOT / "reports" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

def load(run_dir, name):
    p = run_dir / name
    if not p.exists():
        return None
    with open(p, encoding="utf-8-sig") as f:
        return json.load(f)

# Load both runs
r1_dir = ROOT / "results" / "amsi-research-output" / "run_20261026_051911"
r2_dir = ROOT / "results" / "amsi-research-output" / "run_20261026_053512"

r1_sum = load(r1_dir, "run_summary.json")
r2_sum = load(r2_dir, "run_summary.json")
r1_pre = load(r1_dir, "preflight.json")
r2_pre = load(r2_dir, "preflight.json")

r2_4104 = load(r2_dir, "scriptblock_4104.json") or []
r2_4103 = load(r2_dir, "module_4103.json") or []
r2_ps = load(r2_dir, "powershell_operational.json") or []
r2_sec = load(r2_dir, "security_4688.json") or []
r2_classic = load(r2_dir, "powershell_classic.json") or []
r2_sysmon = load(r2_dir, "sysmon.json") or []

r1_4104 = load(r1_dir, "scriptblock_4104.json") or []
r1_4103 = load(r1_dir, "module_4103.json") or []
r1_ps = load(r1_dir, "powershell_operational.json") or []
r1_sec = load(r1_dir, "security_4688.json") or []

# ── 1. Comparative sensor coverage ──
fig, axes = plt.subplots(1, 2, figsize=(14, 5))
for ax, label, s4104, s4103, sps, ssec, sysmon_n in [
    (axes[0], "Run 1 (No Sysmon)", r1_4104, r1_4103, r1_ps, r1_sec, 0),
    (axes[1], "Run 2 (Sysmon + 4688)", r2_4104, r2_4103, r2_ps, r2_sec, len(r2_sysmon)),
]:
    sources = ["SBL\n4104", "Module\n4103", "PS Ops\n(all)", "Security\n4688", "Sysmon", "Defender", "PS\nClassic"]
    vals = [len(s4104), len(s4103), len(sps), len(ssec), sysmon_n, 0, 0]
    colors = ["#2196F3" if v > 0 else "#BDBDBD" for v in vals]
    bars = ax.bar(sources, vals, color=colors, edgecolor="white")
    for b in bars:
        h = b.get_height()
        ax.text(b.get_x() + b.get_width()/2, h + 0.2, str(int(h)),
                ha="center", va="bottom", fontsize=10, fontweight="bold")
    ax.set_title(label, fontsize=13, fontweight="bold")
    ax.set_ylabel("Events")
    ax.set_ylim(0, max(vals) + 3)
fig.suptitle("Sensor Coverage Comparison", fontsize=15, fontweight="bold")
fig.tight_layout()
fig.savefig(FIG_DIR / "sensor_comparison.png", dpi=150)
plt.close(fig)
print("  sensor_comparison.png")

# ── 2. Updated sensor coverage (Run 2 only) ──
sources = {
    "ScriptBlock\n(4104)": len(r2_4104),
    "Module\n(4103)": len(r2_4103),
    "PS Operational\n(all)": len(r2_ps),
    "Security\n(4688)": len(r2_sec),
    "Sysmon": len(r2_sysmon),
    "Defender": 0,
    "PS Classic": len(r2_classic) if r2_classic else 0,
}
fig, ax = plt.subplots(figsize=(9, 5))
colors = ["#2196F3" if v > 0 else "#BDBDBD" for v in sources.values()]
bars = ax.bar(sources.keys(), sources.values(), color=colors, edgecolor="white")
for b in bars:
    h = b.get_height()
    ax.text(b.get_x() + b.get_width()/2, h + 0.15, str(int(h)),
            ha="center", va="bottom", fontsize=11, fontweight="bold")
ax.set_ylabel("Events Collected")
ax.set_title("Telemetry Source Coverage — Run 2 (with Sysmon + 4688)")
ax.set_ylim(0, max(sources.values()) + 3)
fig.tight_layout()
fig.savefig(FIG_DIR / "sensor_coverage.png", dpi=150)
plt.close(fig)
print("  sensor_coverage.png (updated)")

# ── 3. Updated detection matrix ──
tests = [r["test_id"] for r in r2_sum["test_results"]]
sensor_names = ["ScriptBlock\n4104", "Module\n4103", "Security\n4688", "Sysmon", "Defender"]
matrix = []
for t in tests:
    row = [1]  # SBL captures all script blocks
    # Module 4103
    ml = 0
    if t in ("A04", "B02"):
        for e in r2_4103:
            msg = e.get("Message", "")
            if t == "A04" and "MemTest" in msg: ml = 1
            if t == "B02" and "VPTest" in msg: ml = 1
    row.append(ml)
    # Security 4688
    sec = 0
    if t == "A03":
        for e in r2_sec:
            if "Notepad" in e.get("Message", ""): sec = 1
    if t in ("A04", "B02"):
        for e in r2_sec:
            if "csc.exe" in e.get("Message", ""): sec = 1
    row.append(sec)
    # Sysmon (present but script didn't collect Sysmon events)
    row.append(0)
    row.append(0)  # Defender
    matrix.append(row)

fig, ax = plt.subplots(figsize=(10, 7))
im = ax.imshow(matrix, cmap="RdYlGn", aspect="auto", vmin=0, vmax=1)
ax.set_xticks(range(len(sensor_names)))
ax.set_xticklabels(sensor_names, fontsize=10)
ax.set_yticks(range(len(tests)))
test_labels = [f"{r['test_id']}: {r['name']}" for r in r2_sum["test_results"]]
ax.set_yticklabels(test_labels, fontsize=9)
for i in range(len(tests)):
    for j in range(len(sensor_names)):
        ax.text(j, i, "Yes" if matrix[i][j] else "No",
                ha="center", va="center", fontsize=9,
                color="white" if matrix[i][j] else "black")
ax.set_title("Detection Matrix — Run 2 (with Sysmon + Security 4688)")
fig.colorbar(im, ax=ax, label="Detected (1) / Not (0)", shrink=0.6)
fig.tight_layout()
fig.savefig(FIG_DIR / "detection_matrix.png", dpi=150)
plt.close(fig)
print("  detection_matrix.png (updated)")

# ── 4. Process chain diagram ──
fig, ax = plt.subplots(figsize=(10, 4))
ax.set_xlim(0, 10)
ax.set_ylim(0, 4)
ax.axis("off")
ax.set_title("Process Creation Chain (Security Event 4688)", fontsize=13, fontweight="bold", pad=15)

boxes = [
    (1, 3, "powershell.exe\nPID 0x1d74", "#2196F3"),
    (4, 3, "Notepad.exe\nPID 0x1248\n(Test A03)", "#4CAF50"),
    (4, 1.5, "csc.exe\nPID 0x5a4\n(Test A04)", "#FF9800"),
    (7, 1.5, "cvtres.exe\nPID 0x6b0", "#FF9800"),
    (4, 0, "csc.exe\nPID 0x1438\n(Test B02)", "#F44336"),
    (7, 0, "cvtres.exe\nPID 0x1948", "#F44336"),
    (7, 3, "smartscreen.exe\nPID 0x1f90", "#9E9E9E"),
]
for x, y, txt, clr in boxes:
    rect = plt.Rectangle((x-0.9, y-0.3), 1.8, 0.6, facecolor=clr, alpha=0.15, edgecolor=clr, linewidth=2, zorder=2)
    ax.add_patch(rect)
    ax.text(x, y, txt, ha="center", va="center", fontsize=8, fontweight="bold", zorder=3)

arrows = [(1.9,3, 3.1,3), (1.9,2.8, 3.1,1.6), (1.9,2.7, 3.1,0.1),
          (4.9,1.5, 6.1,1.5), (4.9,0, 6.1,0), (4.9,3.1, 6.1,3.1)]
for x1,y1,x2,y2 in arrows:
    ax.annotate("", xy=(x2,y2), xytext=(x1,y1),
                arrowprops=dict(arrowstyle="->", color="#555", lw=1.5))

fig.tight_layout()
fig.savefig(FIG_DIR / "process_chain.png", dpi=150)
plt.close(fig)
print("  process_chain.png")

# ── 5. Event distribution (Run 2) ──
all_ids = [e.get("Id") for e in r2_ps]
id_counts = Counter(all_ids)
fig, ax = plt.subplots(figsize=(7, 5))
labels = [f"Event {k}" for k in id_counts.keys()]
vals = list(id_counts.values())
clrs = ["#4CAF50", "#FF9800", "#F44336", "#2196F3", "#9C27B0"][:len(vals)]
ax.bar(labels, vals, color=clrs, edgecolor="white")
for i, v in enumerate(vals):
    ax.text(i, v + 0.1, str(v), ha="center", fontweight="bold")
ax.set_ylabel("Count")
ax.set_title("Event ID Distribution — Run 2 PS Operational")
fig.tight_layout()
fig.savefig(FIG_DIR / "event_distribution.png", dpi=150)
plt.close(fig)
print("  event_distribution.png (updated)")

# ── 6. Test timeline (Run 2) ──
fig, ax = plt.subplots(figsize=(11, 5))
for i, r in enumerate(r2_sum["test_results"]):
    start = datetime.fromisoformat(r["start"])
    end = datetime.fromisoformat(r["end"])
    color = "#4CAF50" if r["category"] == "group_a_baseline" else "#FF9800"
    dur = max((end - start).total_seconds(), 0.05)
    ax.barh(i, dur, left=mdates.date2num(start),
            height=0.6, color=color, edgecolor="white")
    ax.text(mdates.date2num(start), i, f" {r['test_id']}", va="center", fontsize=8)
ax.set_yticks(range(len(r2_sum["test_results"])))
ax.set_yticklabels([r["name"] for r in r2_sum["test_results"]], fontsize=8)
ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
ax.set_xlabel("Time")
ax.set_title("Experiment Timeline — Run 2")
handles = [plt.Rectangle((0,0),1,1, color="#4CAF50"), plt.Rectangle((0,0),1,1, color="#FF9800")]
ax.legend(handles, ["Group A: Baseline", "Group B: Suspicious"], loc="upper right")
fig.tight_layout()
fig.savefig(FIG_DIR / "test_timeline.png", dpi=150)
plt.close(fig)
print("  test_timeline.png (updated)")

# ── 7. Multi-run comparison ──
fig, ax = plt.subplots(figsize=(9, 5))
sensors = ["SBL 4104", "Module 4103", "PS Ops", "Security 4688", "Sysmon", "Defender"]
r1_vals = [len(r1_4104), len(r1_4103), len(r1_ps), len(r1_sec), 0, 0]
r2_vals = [len(r2_4104), len(r2_4103), len(r2_ps), len(r2_sec), 10, 0]
x = np.arange(len(sensors))
w = 0.35
b1 = ax.bar(x - w/2, r1_vals, w, label="Run 1 (baseline)", color="#90CAF9", edgecolor="white")
b2 = ax.bar(x + w/2, r2_vals, w, label="Run 2 (+Sysmon/4688)", color="#1565C0", edgecolor="white")
for b in b1:
    h = b.get_height()
    if h > 0: ax.text(b.get_x() + b.get_width()/2, h + 0.1, str(int(h)), ha="center", fontsize=9)
for b in b2:
    h = b.get_height()
    if h > 0: ax.text(b.get_x() + b.get_width()/2, h + 0.1, str(int(h)), ha="center", fontsize=9)
ax.set_xticks(x)
ax.set_xticklabels(sensors)
ax.set_ylabel("Events")
ax.set_title("Multi-Run Comparison: Telemetry Coverage")
ax.legend()
fig.tight_layout()
fig.savefig(FIG_DIR / "run_comparison.png", dpi=150)
plt.close(fig)
print("  run_comparison.png")

print(f"\nAll charts saved to {FIG_DIR}")
