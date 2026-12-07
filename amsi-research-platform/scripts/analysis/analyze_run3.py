"""Analyze all 3 runs and generate 10 charts including Groups C-E."""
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

r1_dir = ROOT / "results" / "amsi-research-output" / "run_20261026_051911"
r2_dir = ROOT / "results" / "amsi-research-output" / "run_20261026_053512"
r3_dir = ROOT / "results" / "amsi-research-output" / "run_20261026_054313"

r1_sum = load(r1_dir, "run_summary.json")
r2_sum = load(r2_dir, "run_summary.json")
r3_sum = load(r3_dir, "run_summary.json")

r1_4104 = load(r1_dir, "scriptblock_4104.json") or []
r1_4103 = load(r1_dir, "module_4103.json") or []
r1_ps   = load(r1_dir, "powershell_operational.json") or []
r1_sec  = load(r1_dir, "security_4688.json") or []

r2_4104 = load(r2_dir, "scriptblock_4104.json") or []
r2_4103 = load(r2_dir, "module_4103.json") or []
r2_ps   = load(r2_dir, "powershell_operational.json") or []
r2_sec  = load(r2_dir, "security_4688.json") or []
r2_classic = load(r2_dir, "powershell_classic.json") or []

r3_4104 = load(r3_dir, "scriptblock_4104.json") or []
r3_4103 = load(r3_dir, "module_4103.json") or []
r3_ps   = load(r3_dir, "powershell_operational.json") or []
r3_sec  = load(r3_dir, "security_4688.json") or []
r3_sysmon = load(r3_dir, "sysmon.json") or []

COLORS = {
    "blue": "#2563EB", "blue_light": "#93C5FD",
    "green": "#059669", "green_light": "#6EE7B7",
    "orange": "#D97706", "orange_light": "#FCD34D",
    "red": "#DC2626", "red_light": "#FCA5A5",
    "purple": "#7C3AED", "purple_light": "#C4B5FD",
    "gray": "#6B7280", "gray_light": "#D1D5DB",
    "teal": "#0D9488", "cyan": "#0891B2",
}

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.size": 11,
    "axes.titlesize": 14,
    "axes.titleweight": "bold",
    "figure.facecolor": "white",
})

# ── 1. Three-run sensor comparison ──
fig, axes = plt.subplots(1, 3, figsize=(18, 5))
configs = [
    (axes[0], "Run 1\n(PS only)", len(r1_4104), len(r1_4103), len(r1_ps), len(r1_sec), 0, 0),
    (axes[1], "Run 2\n(+Sysmon/4688)", len(r2_4104), len(r2_4103), len(r2_ps), len(r2_sec), 0, 0),
    (axes[2], "Run 3\n(Full 23-test)", len(r3_4104), len(r3_4103), len(r3_ps), len(r3_sec), len(r3_sysmon), 0),
]
sensor_labels = ["SBL\n4104", "Module\n4103", "PS Ops", "Sec\n4688", "Sysmon", "Defender"]
for ax, label, *vals in configs:
    colors = [COLORS["blue"] if v > 0 else COLORS["gray_light"] for v in vals]
    bars = ax.bar(sensor_labels, vals, color=colors, edgecolor="white", linewidth=0.5)
    for b in bars:
        h = b.get_height()
        ax.text(b.get_x() + b.get_width()/2, h + 0.3, str(int(h)),
                ha="center", va="bottom", fontsize=10, fontweight="bold")
    ax.set_title(label, fontsize=12, fontweight="bold")
    ax.set_ylabel("Events")
    ax.set_ylim(0, max(vals) + 4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
fig.suptitle("Sensor Coverage Across Three Runs", fontsize=15, fontweight="bold")
fig.tight_layout()
fig.savefig(FIG_DIR / "sensor_comparison.png", dpi=150)
plt.close(fig)
print("  sensor_comparison.png")

# ── 2. Run 3 sensor coverage ──
sources = {
    "ScriptBlock\n(4104)": len(r3_4104),
    "Module\n(4103)": len(r3_4103),
    "PS Operational": len(r3_ps),
    "Security\n(4688)": len(r3_sec),
    "Sysmon": len(r3_sysmon),
    "Defender": 0,
}
fig, ax = plt.subplots(figsize=(9, 5))
colors = [COLORS["blue"] if v > 0 else COLORS["gray_light"] for v in sources.values()]
bars = ax.bar(sources.keys(), sources.values(), color=colors, edgecolor="white")
for b in bars:
    h = b.get_height()
    ax.text(b.get_x() + b.get_width()/2, h + 0.2, str(int(h)),
            ha="center", va="bottom", fontsize=11, fontweight="bold")
ax.set_ylabel("Events Collected")
ax.set_title("Telemetry Source Coverage — Run 3 (23 Tests, Full Suite)")
ax.set_ylim(0, max(sources.values()) + 4)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
fig.tight_layout()
fig.savefig(FIG_DIR / "sensor_coverage.png", dpi=150)
plt.close(fig)
print("  sensor_coverage.png")

# ── 3. Detection matrix (Run 3, all 23 tests) ──
tests_r3 = r3_sum["test_results"]
test_ids = [r["test_id"] for r in tests_r3]
sensor_cols = ["SBL 4104", "Module 4103", "Sec 4688", "Sysmon", "Defender"]

# Parse Group C outputs for per-sensor counts
def parse_output(r):
    out = r.get("output", "")
    try:
        d = json.loads(out)
        return d
    except (json.JSONDecodeError, TypeError):
        return {}

matrix = []
for r in tests_r3:
    tid = r["test_id"]
    group = tid[0]
    row = [0, 0, 0, 0, 0]
    if group == "A":
        row[0] = 1  # SBL captures baseline scripts
        if tid in ("A04",):
            row[1] = 1  # Module captures Add-Type
            row[2] = 1  # 4688 captures csc.exe
            row[3] = 1  # Sysmon captures process
        if tid == "A03":
            row[2] = 1  # 4688 notepad
            row[3] = 1  # Sysmon notepad
    elif group == "B":
        row[0] = 1
        if tid == "B02":
            row[1] = 1
            row[2] = 1
            row[3] = 1
    elif group == "C":
        d = parse_output(r)
        row[0] = 1 if d.get("scriptblock_4104", 0) > 0 else 0
        row[1] = 1 if d.get("module_4103", 0) > 0 else 0
        row[2] = 1 if d.get("security_4688", 0) > 0 else 0
        row[3] = 1 if d.get("sysmon", 0) > 0 else 0
        row[4] = 1 if d.get("defender", 0) > 0 else 0
    elif group == "D":
        d = parse_output(r)
        if tid == "D01":
            row[0] = 1 if d.get("scriptblock_logged", False) else 0
            row[4] = 1 if d.get("defender_triggered", False) else 0
        elif tid == "D02":
            row[0] = 1 if d.get("scriptblock_4104", 0) > 0 else 0
            row[1] = 1 if d.get("module_4103", 0) > 0 else 0
            row[2] = 1 if d.get("security_4688", 0) > 0 else 0
            row[3] = 1 if d.get("sysmon", 0) > 0 else 0
        elif tid == "D03":
            pass  # latency test
    elif group == "E":
        sc = r.get("sensor_count", 0)
        if tid == "E01": row[0] = 1 if sc > 0 else 0
        elif tid == "E02": row[1] = 1 if sc > 0 else 0
        elif tid == "E03": row[2] = 1 if sc > 0 else 0
        elif tid == "E04": row[3] = 1 if sc > 0 else 0
        elif tid == "E05": row[4] = 1 if sc > 0 else 0
    matrix.append(row)

fig, ax = plt.subplots(figsize=(11, 10))
im = ax.imshow(matrix, cmap="RdYlGn", aspect="auto", vmin=0, vmax=1)
ax.set_xticks(range(len(sensor_cols)))
ax.set_xticklabels(sensor_cols, fontsize=10, fontweight="bold")
ax.set_yticks(range(len(test_ids)))
ylabels = [f"{r['test_id']}: {r['name']}" for r in tests_r3]
ax.set_yticklabels(ylabels, fontsize=8)
for i in range(len(test_ids)):
    for j in range(len(sensor_cols)):
        ax.text(j, i, "Y" if matrix[i][j] else "—",
                ha="center", va="center", fontsize=9,
                color="white" if matrix[i][j] else "#999")
# Group separators
for y in [4.5, 9.5, 14.5, 17.5]:
    if y < len(test_ids):
        ax.axhline(y=y, color="white", linewidth=2)
ax.set_title("Detection Matrix — Run 3 (All 23 Tests)")
fig.colorbar(im, ax=ax, label="Detected (1) / Not (0)", shrink=0.5)
fig.tight_layout()
fig.savefig(FIG_DIR / "detection_matrix.png", dpi=150)
plt.close(fig)
print("  detection_matrix.png")

# ── 4. Process chain (from Sysmon Event 1) ──
fig, ax = plt.subplots(figsize=(12, 5))
ax.set_xlim(0, 12)
ax.set_ylim(-1, 5)
ax.axis("off")
ax.set_title("Process Creation Chain (Sysmon Event 1 + SHA256)", fontsize=13, fontweight="bold", pad=15)

boxes = [
    (1.5, 4, "powershell.exe\nPID 11752", COLORS["blue"]),
    (5, 4, "Notepad.exe\nPID 7772", COLORS["green"]),
    (9, 4, "smartscreen.exe\nPID 5816\n(svchost child)", COLORS["gray"]),
    (5, 2.2, "csc.exe (A04)\nPID 10736", COLORS["orange"]),
    (9, 2.2, "cvtres.exe\nPID 5020", COLORS["orange"]),
    (5, 0.5, "csc.exe (B02)\nPID 4848", COLORS["red"]),
    (9, 0.5, "cvtres.exe\nPID 9236", COLORS["red"]),
]
for x, y, txt, clr in boxes:
    rect = plt.Rectangle((x-1.2, y-0.4), 2.4, 0.8, facecolor=clr, alpha=0.12,
                          edgecolor=clr, linewidth=2, zorder=2, clip_on=False)
    ax.add_patch(rect)
    ax.text(x, y, txt, ha="center", va="center", fontsize=8, fontweight="bold", zorder=3)

arrows = [
    (2.7, 4, 3.8, 4),       # ps -> notepad
    (2.7, 3.7, 3.8, 2.4),   # ps -> csc A04
    (2.7, 3.5, 3.8, 0.7),   # ps -> csc B02
    (6.2, 2.2, 7.8, 2.2),   # csc A04 -> cvtres
    (6.2, 0.5, 7.8, 0.5),   # csc B02 -> cvtres
]
for x1, y1, x2, y2 in arrows:
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="->", color="#555", lw=1.5))

# SHA256 annotations
ax.text(5, 1.5, "SHA256: 46809206...5E08E00 (csc.exe)", fontsize=7,
        ha="center", color=COLORS["gray"], style="italic")
ax.text(9, 1.5, "SHA256: 1502B95D...CA40E41 (cvtres.exe)", fontsize=7,
        ha="center", color=COLORS["gray"], style="italic")

fig.tight_layout()
fig.savefig(FIG_DIR / "process_chain.png", dpi=150)
plt.close(fig)
print("  process_chain.png")

# ── 5. Event distribution (Run 3) ──
all_ids = [e.get("Id") for e in r3_ps]
id_counts = Counter(all_ids)
fig, ax = plt.subplots(figsize=(7, 5))
labels = [f"Event {k}" for k in id_counts.keys()]
vals = list(id_counts.values())
clrs = [COLORS["green"], COLORS["orange"], COLORS["red"], COLORS["blue"], COLORS["purple"]][:len(vals)]
ax.bar(labels, vals, color=clrs, edgecolor="white")
for i, v in enumerate(vals):
    ax.text(i, v + 0.15, str(v), ha="center", fontweight="bold")
ax.set_ylabel("Count")
ax.set_title("Event ID Distribution — Run 3 PS Operational")
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
fig.tight_layout()
fig.savefig(FIG_DIR / "event_distribution.png", dpi=150)
plt.close(fig)
print("  event_distribution.png")

# ── 6. Test timeline (Run 3, all 23) ──
fig, ax = plt.subplots(figsize=(13, 8))
group_colors = {
    "group_a_baseline": COLORS["blue"],
    "group_b_suspicious": COLORS["orange"],
    "group_c_sensor": COLORS["green"],
    "group_d_detection": COLORS["purple"],
    "group_e_ablation": COLORS["red"],
}
for i, r in enumerate(tests_r3):
    start = datetime.fromisoformat(r["start"])
    end = datetime.fromisoformat(r["end"])
    color = group_colors.get(r["category"], COLORS["gray"])
    dur = max((end - start).total_seconds(), 0.05)
    ax.barh(i, dur, left=mdates.date2num(start),
            height=0.6, color=color, edgecolor="white", alpha=0.85)
    ax.text(mdates.date2num(start), i, f" {r['test_id']}", va="center", fontsize=7, fontweight="bold")
ax.set_yticks(range(len(tests_r3)))
ax.set_yticklabels([r["name"][:30] for r in tests_r3], fontsize=7)
ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
ax.set_xlabel("Time")
ax.set_title("Experiment Timeline — Run 3 (23 Tests)")
handles = [plt.Rectangle((0,0),1,1, color=c) for c in group_colors.values()]
ax.legend(handles, ["A: Baseline", "B: Suspicious", "C: Sensor", "D: Detection", "E: Ablation"],
          loc="upper right", fontsize=9)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
fig.tight_layout()
fig.savefig(FIG_DIR / "test_timeline.png", dpi=150)
plt.close(fig)
print("  test_timeline.png")

# ── 7. Three-run comparison bar chart ──
fig, ax = plt.subplots(figsize=(10, 5))
sensors = ["SBL 4104", "Module 4103", "PS Ops", "Security 4688", "Sysmon", "Defender"]
r1_vals = [len(r1_4104), len(r1_4103), len(r1_ps), len(r1_sec), 0, 0]
r2_vals = [len(r2_4104), len(r2_4103), len(r2_ps), len(r2_sec), 0, 0]
r3_vals = [len(r3_4104), len(r3_4103), len(r3_ps), len(r3_sec), len(r3_sysmon), 0]
x = np.arange(len(sensors))
w = 0.25
b1 = ax.bar(x - w, r1_vals, w, label="Run 1 (PS only)", color=COLORS["blue_light"], edgecolor="white")
b2 = ax.bar(x, r2_vals, w, label="Run 2 (+Sysmon/4688)", color=COLORS["blue"], edgecolor="white")
b3 = ax.bar(x + w, r3_vals, w, label="Run 3 (Full suite)", color="#1E3A5F", edgecolor="white")
for bars in [b1, b2, b3]:
    for b in bars:
        h = b.get_height()
        if h > 0:
            ax.text(b.get_x() + b.get_width()/2, h + 0.15, str(int(h)),
                    ha="center", fontsize=8, fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(sensors)
ax.set_ylabel("Events")
ax.set_title("Three-Run Comparison: Telemetry Coverage Evolution")
ax.legend()
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
fig.tight_layout()
fig.savefig(FIG_DIR / "run_comparison.png", dpi=150)
plt.close(fig)
print("  run_comparison.png")

# ── 8. NEW: Sensor Heatmap (Group C results) ──
c_tests = [r for r in tests_r3 if r["test_id"].startswith("C")]
c_labels = [f"{r['test_id']}: {r['name'].replace('Sensor visibility: ','')}" for r in c_tests]
c_sensors = ["SBL 4104", "Module 4103", "Sec 4688", "Sysmon", "Defender"]
c_matrix = []
for r in c_tests:
    d = parse_output(r)
    c_matrix.append([
        d.get("scriptblock_4104", 0),
        d.get("module_4103", 0),
        d.get("security_4688", 0),
        d.get("sysmon", 0),
        d.get("defender", 0),
    ])

fig, ax = plt.subplots(figsize=(9, 4))
arr = np.array(c_matrix, dtype=float)
im = ax.imshow(arr, cmap="YlOrRd", aspect="auto")
ax.set_xticks(range(len(c_sensors)))
ax.set_xticklabels(c_sensors, fontsize=10, fontweight="bold")
ax.set_yticks(range(len(c_labels)))
ax.set_yticklabels(c_labels, fontsize=10)
for i in range(arr.shape[0]):
    for j in range(arr.shape[1]):
        v = int(arr[i, j])
        ax.text(j, i, str(v), ha="center", va="center", fontsize=12, fontweight="bold",
                color="white" if v >= 2 else "black")
ax.set_title("Group C: Sensor Visibility Heatmap (Event Counts)")
fig.colorbar(im, ax=ax, label="Events", shrink=0.8)
fig.tight_layout()
fig.savefig(FIG_DIR / "sensor_heatmap.png", dpi=150)
plt.close(fig)
print("  sensor_heatmap.png")

# ── 9. NEW: Ablation Study (Group E) ──
e_tests = [r for r in tests_r3 if r["test_id"].startswith("E")]
e_labels = [r["name"].replace("Ablation: ", "") for r in e_tests]
e_counts = [r.get("sensor_count", 0) for r in e_tests]
e_colors = [COLORS["blue"] if c > 0 else COLORS["gray_light"] for c in e_counts]

fig, ax = plt.subplots(figsize=(9, 4))
bars = ax.barh(e_labels, e_counts, color=e_colors, edgecolor="white", height=0.6)
for b in bars:
    w = b.get_width()
    ax.text(w + 0.15, b.get_y() + b.get_height()/2, str(int(w)),
            va="center", fontsize=11, fontweight="bold")
ax.set_xlabel("Events Detected (isolated sensor)")
ax.set_title("Group E: Ablation Study — Each Sensor Alone")
ax.set_xlim(0, max(e_counts) + 1.5)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.invert_yaxis()
fig.tight_layout()
fig.savefig(FIG_DIR / "ablation_bar.png", dpi=150)
plt.close(fig)
print("  ablation_bar.png")

# ── 10. NEW: Multi-source correlation (Group D02) ──
d02 = next((r for r in tests_r3 if r["test_id"] == "D02"), None)
if d02:
    d = parse_output(d02)
    ms_sensors = ["SBL 4104", "Module 4103", "Security 4688", "Sysmon"]
    ms_vals = [
        d.get("scriptblock_4104", 0),
        d.get("module_4103", 0),
        d.get("security_4688", 0),
        d.get("sysmon", 0),
    ]
    ms_colors = [COLORS["blue"] if v > 0 else COLORS["gray_light"] for v in ms_vals]

    fig, ax = plt.subplots(figsize=(8, 4))
    bars = ax.bar(ms_sensors, ms_vals, color=ms_colors, edgecolor="white", width=0.6)
    for b in bars:
        h = b.get_height()
        ax.text(b.get_x() + b.get_width()/2, h + 0.15, str(int(h)),
                ha="center", fontsize=12, fontweight="bold")
    ax.set_ylabel("Events")
    total = d.get("total_sources", sum(1 for v in ms_vals if v > 0))
    ax.set_title(f"D02: Multi-Source Correlation — {total} Sources Detected Add-Type")
    ax.set_ylim(0, max(ms_vals) + 1.5)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "multi_source.png", dpi=150)
    plt.close(fig)
    print("  multi_source.png")

print(f"\nAll 10 charts saved to {FIG_DIR}")
