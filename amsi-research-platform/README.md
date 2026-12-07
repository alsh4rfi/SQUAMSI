# Systematic Evaluation and Enhancement of AmsiScanBuffer Memory Patching Bypass Techniques Against Current-Generation Windows Defenses

Undergraduate Final Year Project (FYP) — Sultan Qaboos University, Department of Computer Science

## Team

| Name | Student ID | Course |
|------|-----------|--------|
| Abdullah Al-Sharafi | 135631 | COMP5900 |
| Mohammed Sultan Salim Al Harthy | 138970 | COMP5900 |
| Qusay Amur Ali Alshueili | 136722 | COMP5900 |
| Ibrahim Ahmed Ibrahim Al Toubi | 139337 | COMP5900 |

**Supervisor:** Dr. Shadha Al Amri

## Overview

This platform provides a controlled, reproducible evaluation framework for measuring the detection footprint of AmsiScanBuffer memory-patching techniques against modern Windows defensive controls. It collects and correlates telemetry from multiple Windows security sources, runs safe labelled experiments, evaluates detection rules, and produces evidence-based analysis.

**This is a defensive research tool.** It does not implement working AMSI bypasses, automated evasion, or payload delivery. All experiments use benign simulations and clearly labelled synthetic data.

## Architecture

```
Environment Discovery --> Telemetry Collection --> Event Normalisation
        |                       |                        |
        v                       v                        v
  Lab Readiness           Raw Evidence            Common Schema
        |                       |                        |
        v                       v                        v
  Experiment Runner -----> Correlation Engine ----> Analysis Engine
                                |                        |
                                v                        v
                        Detection Rules           Metrics & Charts
                                |                        |
                                v                        v
                         Validation Report     Research Dashboard
```

### Components

- **Discovery** (`src/discovery/`) — Environment preflight checks and capability inventory
- **Collectors** (`src/collectors/`) — Windows Event Log, ETW, Sysmon, and Defender telemetry collection
- **Normalisation** (`src/normalisation/`) — Common event schema with provenance tracking
- **Correlation** (`src/correlation/`) — Cross-source event linking by timestamp, PID, and run ID
- **Experiments** (`src/experiments/`) — Declarative test runner with safety classification
- **Analysis** (`src/analysis/`) — Metric calculations, sensor comparisons, ablation analysis
- **Detections** (`src/detections/`) — Detection rule engine with Sigma-style rules
- **Storage** (`src/storage/`) — Evidence integrity, checksums, and schema versioning
- **Reporting** (`src/reporting/`) — Charts, tables, and exportable reports
- **Dashboard** (`dashboard/`) — Local Flask web interface for reviewing experiments

## Quick Start

### Prerequisites

- Python 3.10 or later
- Windows 11 laboratory VM with Microsoft Defender enabled
- Administrator privileges on the lab VM
- PowerShell 5.1+ with Script Block Logging enabled

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd amsi-research-platform

# Create virtual environment
python -m venv .venv
.venv\Scripts\activate

# Install dependencies
pip install -e ".[dev]"

# Copy and configure environment
copy .env.example .env
copy config\lab.example.yaml config\lab.yaml
# Edit .env and config\lab.yaml with your environment details
```

### Run Preflight Checks

```powershell
# On the lab VM
amsi-preflight
# or
python -m src.discovery.preflight
```

### Run Experiments

```powershell
# Run the full safe experiment matrix
amsi-experiment --config config/experiments.yaml --group A

# Run a specific test
amsi-experiment --test B-001
```

### Analyse Results

```powershell
# Generate analysis report
amsi-analyse --input data/ --output results/

# Launch dashboard
amsi-dashboard
```

## Safety Notice

This platform is designed exclusively for **defensive security research** within a controlled laboratory environment.

- No working AMSI bypass code is included
- All simulations use benign, clearly labelled test cases
- Experiments must not disable security controls
- Real technique descriptions are limited to what is necessary for academic explanation and detection engineering
- Testing against external or production systems is strictly prohibited

## Directory Structure

```
amsi-research-platform/
+-- config/              Configuration files
+-- src/                 Core platform source code
+-- dashboard/           Flask web dashboard
+-- tests/               Unit, integration, and safety tests
+-- detection-rules/     Sigma rules, native queries, hunting content
+-- data/                Collected telemetry and synthetic fixtures
+-- results/             Analysis output, charts, and reports
+-- scripts/             Standalone preflight, collection, and validation scripts
+-- docs/                Research documentation and methodology
+-- reports/             Academic report support materials
```

## Testing

```bash
# Run all tests
pytest

# Run only unit tests
pytest -m unit

# Run with coverage
pytest --cov=src --cov-report=html
```

## License

MIT License. See [LICENSE](LICENSE) for details.
