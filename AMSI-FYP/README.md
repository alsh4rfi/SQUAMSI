# SQUAMSI

**Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Dashboard-000000?logo=flask&logoColor=white)
![Windows 11](https://img.shields.io/badge/Windows_11-Lab_Tested-0078D4?logo=windows11&logoColor=white)
![License](https://img.shields.io/badge/License-Educational_Research-orange)

> Sultan Qaboos University | Department of Computer Science | COMP5900 Final Year Project 2026
> Supervised by **Dr. Shadha Al Amri**

---

## About

SQUAMSI is a defensive research project that **systematically evaluates** how AmsiScanBuffer memory patching bypass techniques interact with Windows defensive telemetry. It implements an **enhanced bypass variant** with a measurably reduced detection footprint and produces **detection signatures** to help defenders catch both baseline and enhanced techniques.

The project includes:
- An **observation and analysis platform** (Flask web dashboard) for exploring telemetry, correlating events, and generating reports
- A **live bypass testing framework** (PowerShell) that was executed on an isolated Windows 11 lab VM to produce empirical detection data
- **21 detection rules** (Sigma, YARA, SIEM) targeting both baseline and enhanced bypass variants

> **Disclaimer:** This project is for **educational and defensive research purposes only**. No bypass is implemented or executed on production systems. All testing was conducted in isolated lab environments with informed authorization. The goal is to strengthen defensive capabilities, not to enable attacks.

---

## Key Results

| Metric | Value |
|--------|-------|
| **Detection Footprint Reduction** | **70%** (10/12 &rarr; 3/12) |
| **SQUAMSI Bypass Success Rate** | **100%** (all runs) |
| **Live VM Experiments** | **39** (13 variants &times; 3 runs) |
| **Persistent Detection Vector** | **ETW Event 4103** (Add-Type compilation) |
| **Detection Rules Produced** | **21** (10 Sigma + 7 YARA + 4 SIEM) |

### Live VM Detection Matrix

| Variant | Defender | SBL (4104) | ETW (4103) | Sysmon | Bypass |
|---------|:--------:|:----------:|:----------:|:------:|:------:|
| Baseline (Rasta Mouse) | 3/3 | ~1/3 | 3/3 | 3/3 | 0/3 |
| SQUAMSI Full (all 4 layers) | **0/3** | **0/3** | 3/3 | **0/3** | **3/3** |

**Key finding:** ETW Event 4103 (Add-Type command invocation logging) is the **sole persistent detection vector** that survives all evasion layers. This event fires whenever PowerShell compiles inline C# via `Add-Type`, regardless of the evasion techniques applied.

---

## The Four Evasion Layers

SQUAMSI replaces each detectable component of the baseline bypass with a lower-visibility alternative:

| Layer | Baseline | SQUAMSI | What It Evades |
|-------|----------|---------|----------------|
| **Direct Syscalls** | `VirtualProtect` (kernel32) | `NtProtectVirtualMemory` (ntdll) | API-level monitoring, Sysmon |
| **Manual PE Walk** | `GetProcAddress` | Manual export table traversal | Import table hooking |
| **XOR Encryption** | Plaintext string literals | XOR-encrypted, runtime decryption | Static string signatures |
| **Arithmetic Patch** | Static byte array `{0xB8, 0x57, ...}` | Runtime arithmetic construction | Byte-pattern signatures |

---

## Architecture

### 1. AMSI Research Platform (`dashboard/` + `arp/`)

A Flask web application with 14 pages and a full REST API:

| Section | Pages |
|---------|-------|
| **Research** | Overview, Live Monitoring, Experiments, Variant Laboratory |
| **Analysis** | Detection Analysis, Telemetry Explorer, Event Correlation, Sensor Management, Statistical Analysis |
| **Outputs** | Detection Rules, Reports, Evidence Repository |
| **System** | Laboratory Configuration, System Settings |

- **Backend:** `arp/` package (17 modules) &mdash; ingestion, detection engine, correlation, evidence packaging, variant catalog, statistical analysis, report generation
- **API:** RESTful JSON API at `/api/v1` (1300+ lines)
- **Storage:** SQLite with structured telemetry, detection results, and evidence packages
- **Frontend:** ES-module client with interactive charts and data tables

### 2. Bypass Testing Framework (`bypass/`)

| Script | Purpose |
|--------|---------|
| `Invoke-AMSIBypass.ps1` | Baseline (Rasta Mouse) + SQUAMSI enhanced bypass engine with toggleable evasion layers |
| `Invoke-TestHarness.ps1` | Automated detection measurement: snapshots event logs, executes bypass, collects telemetry from 4 sources, exports structured JSON |
| `Run-AllTests.ps1` | Campaign runner: 13 variants &times; 3 runs = 39 experiments |
| `analyze_live_results.py` | Empirical analysis with stale Defender alert correction |
| `export_detection_matrix.py` | Formal detection matrix export (CSV + Markdown) |
| `detection_matrix.html` | Standalone interactive dashboard (Plotly) |

### 3. Detection Rules (`detection-rules/`)

| Format | Count | Coverage |
|--------|:-----:|----------|
| **Sigma** | 10 | Tiered rules from baseline patch detection to SQUAMSI composite |
| **YARA** | 7 | Byte patterns, script indicators, per-layer signatures |
| **SIEM** | 4 | Multi-signal correlation rules for baseline and SQUAMSI |
| **Converted** | 22 | pySigma output for Splunk, Elastic, KQL |

---

## Project Structure

```
AMSI-FYP/
├── bypass/                     # Live bypass implementation + measurement framework
│   ├── Invoke-AMSIBypass.ps1       # Baseline + SQUAMSI bypass engine
│   ├── Invoke-TestHarness.ps1      # Detection measurement framework
│   ├── Run-AllTests.ps1            # 13 variants x 3 runs campaign
│   ├── analyze_live_results.py     # Live results analysis
│   ├── export_detection_matrix.py  # Formal matrix export (CSV/Markdown)
│   └── detection_matrix.html       # Interactive dashboard
├── arp/                        # Platform package (17 modules)
│   ├── db.py, ingest.py, pipeline.py, parsing.py
│   ├── detection.py, correlation.py, analysis.py
│   ├── evidence.py, variants.py, catalog.py
│   ├── stats.py, rules_export.py, live.py
│   └── __main__.py                 # CLI entry point
├── dashboard/                  # Flask web application
│   ├── app.py                      # 14-page application factory
│   ├── api.py                      # REST API (/api/v1)
│   ├── templates/                  # HTML shell
│   └── static/                     # ES-module client, CSS, assets
├── detection-rules/            # Detection signatures (Outcome 3)
│   ├── sigma/                      # 10 Sigma rules
│   ├── yara/                       # 7 YARA rules
│   ├── siem/                       # 4 SIEM correlation rules
│   └── converted/                  # Splunk, Elastic, KQL conversions
├── results/
│   ├── live/                       # 39 live VM results (empirical data)
│   ├── detection_matrix_live.csv   # Formal detection matrix
│   └── detection_matrix_live.md    # Report-ready Markdown table
├── docs/                       # Methodology, traceability, architecture
│   ├── methodology.md              # Reproducible evaluation methodology
│   └── REQUIREMENTS_TRACEABILITY.md
├── scripts/lab/                # Lab collection harness
├── tests/                      # 449 tests (unit, integration, platform)
└── SQUAMSI_Presentation.pptx   # 25-slide FYP presentation
```

---

## Quick Start

### Prerequisites

- Python 3.10+
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/alsh4rfi/FYP.git
cd FYP

# Install dependencies
pip install flask scipy pyyaml reportlab

# Optional: rule conversion tools
pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto

# Bootstrap the database and start the dashboard
python -m arp bootstrap
python -m arp serve
```

Open **http://127.0.0.1:5000** in your browser.

### Running Bypass Tests (Lab VM Only)

```powershell
# On the isolated Windows 11 lab VM (elevated PowerShell):
Add-MpPreference -ExclusionPath "C:\AMSI-FYP-Tests"
# Copy bypass/ folder to C:\AMSI-FYP-Tests, then:
cd C:\AMSI-FYP-Tests
powershell -ExecutionPolicy Bypass -File .\Run-AllTests.ps1
# Results: ..\results\live\*.json
```

---

## Methodology

The evaluation follows a rigorous **single-variable ablation design**:

1. **Lab Setup:** Windows 11 VM with Defender, Script Block Logging, ETW, and Sysmon all active
2. **Baseline:** Canonical Rasta Mouse AmsiScanBuffer patch (2021)
3. **Ablation:** Each of 4 evasion layers toggled independently, then in combinations, then all together
4. **Measurement:** Automated 5-step pipeline (snapshot &rarr; execute &rarr; wait &rarr; collect &rarr; export)
5. **Analysis:** Stale Defender alert correction, detection footprint scoring, per-layer impact assessment

Full methodology: [`docs/methodology.md`](docs/methodology.md)

---

## Tests

```bash
python -m pytest                              # 449 tests
python -m playwright install chromium          # once, for browser tests
```

---

## Documentation

| Document | Purpose |
|----------|---------|
| [`docs/methodology.md`](docs/methodology.md) | Reproducible evaluation methodology (Outcome 4) |
| [`docs/REQUIREMENTS_TRACEABILITY.md`](docs/REQUIREMENTS_TRACEABILITY.md) | Six objectives mapped to evidence |
| [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) | What the results can and cannot support |
| [`docs/AI_USE_RECORD.md`](docs/AI_USE_RECORD.md) | AI usage disclosure |
| [`results/detection_matrix_live.md`](results/detection_matrix_live.md) | Formal detection matrix (Outcome 1) |

---

## Credits

**Abdullah Al Sharafi** — Sultan Qaboos University, College of Science, Department of Computer Science

**Supervisor:** Dr. Shadha Al Amri

COMP5900 Final Year Project, 2026

---

## License

This project is developed for academic research purposes at Sultan Qaboos University. All bypass testing was conducted in isolated, authorized lab environments. The detection rules and methodology are intended to **strengthen defensive capabilities**.
