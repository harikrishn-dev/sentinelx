# SentinelX — Intelligent Threat Detection, Attack Correlation & Incident Investigation Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB.svg)](https://www.python.org/)
[![React 18 + TypeScript](https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-61DAFB.svg)](frontend/)

**SentinelX** is a defensive, CPU-friendly miniature Security Operations Center (SOC) platform built to ingest multi-source security telemetry, run Sigma-compatible detection and multi-stage correlation rules, map coverage to MITRE ATT&CK, enrich indicators with STIX 2.1 threat intelligence, score behavioral anomalies using unsupervised machine learning, and reconstruct interactive attack graphs for end-to-end incident investigation.

---

## Problem Statement

Modern SOC analysts face three persistent operational bottlenecks:
1. **Fragmented Telemetry**: Endpoint (Windows Sysmon), host authentication (Linux `auth.log`), perimeter IDS (Suricata EVE), and network metadata (Zeek JSON) arrive in incompatible schemas.
2. **Alert Fatigue Without Context**: Isolated alerts fail to show how an external SSH brute force, a sudo escalation, an encoded PowerShell command, and a DNS tunnel belong to a single intrusion chain.
3. **Blind Spots Between Rules and ML**: Deterministic rules catch known TTPs with high precision but miss low-and-slow volumetric anomalies, while pure ML models lack deterministic explainability without baseline grounding.

SentinelX bridges these gaps in a self-contained, local-first defensive engineering platform requiring zero paid APIs and zero GPU hardware.

---

## Architecture

```mermaid
flowchart LR
    subgraph Telemetry["Multi-Source Security Telemetry"]
        S1["Windows Sysmon (XML/JSON)"]
        S2["Linux auth.log (Syslog)"]
        S3["Suricata EVE JSON"]
        S4["Zeek JSON (conn/dns/http)"]
    end

    subgraph Core["SentinelX Backend (FastAPI + SQLAlchemy)"]
        P["Telemetry Parsers & CEM Normalization"]
        TI["Threat Intel & STIX 2.1 Enrichment"]
        DE["Sigma-Compatible Detection & Correlation Engine"]
        ML["ML Behavioral Anomaly Detector (Isolation Forest + Robust Z)"]
        CG["NetworkX Attack Correlation Graph"]
        MA["MITRE ATT&CK Coverage & Navigator v4.5 Export"]
        CM["Case Management & Incident Report Generator"]
    end

    subgraph UI["Dark SOC Console (React + TypeScript + Cytoscape.js)"]
        D1["10-Page Investigation & Rule Lab Interface"]
    end

    Telemetry --> P --> TI --> DE
    P --> ML
    DE --> CG
    DE --> MA
    DE --> CM
    CG --> D1
    ML --> D1
    MA --> D1
    CM --> D1
```

---

## Core Capabilities

| Module | Key Implementation Details |
| :--- | :--- |
| **A. Security Telemetry Ingestion** | Parsers for Windows Sysmon (XML & JSON), Linux `auth.log`, Suricata EVE JSON, and Zeek JSON; Common Event Model (CEM) normalization; raw event preservation; SHA-256 UID deduplication; malformed-record quarantine; historical replay. |
| **B. Sigma-Compatible Detection Engine** | 12 original YAML rules validated via `pySigma` (`SigmaRule.from_dict`); supports `contains`, `startswith`, `endswith`, `re`, `all`, `gt`/`lt`, boolean conditions, sliding-window thresholds, multi-stage entity correlation, and embedded positive/negative test fixtures. |
| **C. Attack Correlation Graph** | `NetworkX` MultiDiGraph linking IPs, Hosts, Users, Processes, Domains, File Hashes, Alerts, and Cases strictly via telemetry-backed edges; connected-component clustering, chronological incident timelines, and interactive `Cytoscape.js` exploration with node evidence inspection. |
| **D. MITRE ATT&CK Mapping** | Enterprise ATT&CK v16.1 tactic/technique matrix showing rule coverage vs active detections, plus one-click export of official **ATT&CK Navigator v4.5 JSON layers**. |
| **E. Threat Intelligence Enrichment** | Local & STIX 2.1 (`stix2`) bundle imports for IP, domain, URL, SHA-256, and MD5 indicators; source attribution, confidence, freshness decay, and explicit uncertainty notes (matches are investigative leads, never automatic proof of compromise). |
| **F. Incident Investigation & Case Management** | Alert triage queue, case lifecycle (`New` -> `Investigating` -> `Escalated` -> `Resolved` / `False Positive`), analyst notes, linked evidence timeline, human-approval-required containment recommendations, and Markdown/JSON incident report export. |
| **G. ML Behavioral Anomaly Detection** | `scikit-learn` Isolation Forest (`n_estimators=150`, `random_state=42`) combined with Median/MAD Robust Z-Score over 15-minute behavioral windows across 11 engineered auth/network features, with per-feature contribution explanations and ML-vs-Rules evaluation. |

---

## Verified Benchmark & Test Results

All metrics below are directly measured by `pytest -v tests/test_sentinelx.py` and `python scripts/run_benchmarks.py` on SentinelX's labelled synthetic showcase scenario (**Operation Midnight Pivot**, 256 valid events + 2 intentionally malformed records, 142 fifteen-minute behavioral windows):

### 1. Detection Rule Quality & Replay Latency
- **Automated Rule Unit Tests**: **12 / 12 rules passed** (23 / 23 positive & negative fixtures, **100% pass rate**)
- **pySigma Validation**: **11 / 11** standard Sigma rules validated via `SigmaRule.from_dict()` (+ 1 multi-stage correlation rule)
- **Event-Level Replay Benchmark**: Precision **1.0000** (18 TP, 0 FP, 226 TN, 12 FN), Recall **0.6000**, F1 **0.7500**, False Positive Rate **0.0000**, Replay Latency **4.17 ms** (~61,400 events/sec in-memory replay)
- *Note*: The 12 event-level false negatives intentionally include 5 stealthy off-hours port-443 exfiltration flows designed without static signatures to test ML detection value.

### 2. Window-Level Comparison: Rules vs. ML Behavioral Anomaly Detection (`contamination=0.05`)

| Detection Approach | TP / FP / TN / FN | Precision | Recall | F1-Score | False Positive Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Rule-Based Sigma Engine** | 4 / 0 / 137 / 1 | 100.0% | 80.0% | 0.8889 | 0.00% |
| **ML (Isolation Forest + Robust Z)** | 5 / 3 / 134 / 0 | 62.5% | 100.0% | 0.7692 | 2.19% |
| **Hybrid Union (Rules ∪ ML)** | 5 / 3 / 134 / 0 | 62.5% | 100.0% | 0.7692 | 2.19% |

- **True Positive Overlap**: 4 windows caught by both Rules and ML; **1 malicious window caught exclusively by ML** (stealthy off-hours port-443 egress from `10.24.10.88`).
- **Evaluation Caveat**: All metrics reflect replay evaluation on labelled synthetic fixtures, not operational production MTTD or MTTR.

---

## Quick Start (Local & Docker)

### Option 1: One-Command Docker Deployment (Recommended)
```bash
git clone https://github.com/harikrishn-dev/sentinelx.git
cd sentinelx
docker compose up --build
```
Open **http://localhost:8000** — SentinelX automatically initializes SQLite, imports the synthetic STIX 2.1 bundle, replays **Operation Midnight Pivot (SIMULATION)**, runs all 12 rules + ML anomaly detection, and opens Investigation Case `INC-2026-001`.

### Option 2: Local Python + Node Setup (Windows 11 / Linux / macOS)
```bash
# 1. Backend dependencies
pip install -r backend/requirements.txt

# 2. One-command CLI showcase demo & report export (auto-generates synthetic telemetry)
python scripts/run_demo.py

# 3. Build frontend
cd frontend && npm install && npm run build && cd ..

# 4. Launch unified SOC platform
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### Run Automated Tests & Benchmarks
```bash
python scripts/generate_scenario.py
pytest -v tests/test_sentinelx.py
python scripts/run_benchmarks.py
```

---

## 10-Page Dark SOC Dashboard

1. **Security Overview** — KPIs, hourly events vs. alerts timeline, source breakdown, rule triggers, suspicious entities.
2. **Event Explorer** — Search/filter CEM events, inspect preserved raw logs & TI enrichment hits, paste raw logs for live ingestion.
3. **Detection Alerts** — Explainable rule/threshold/correlation alerts, status triage, one-click case escalation.
4. **Attack Correlation Graph** — Interactive `Cytoscape.js` graph with CoSE/Breadthfirst/Circle layouts, node/edge evidence inspector, and incident timeline.
5. **MITRE ATT&CK Coverage** — Tactic-by-technique coverage matrix with ATT&CK Navigator v4.5 JSON export.
6. **Threat Intelligence** — Indicator catalog, STIX 2.1 bundle importer, confidence/freshness decay, and uncertainty guidance.
7. **Incident Investigation** — Case lifecycle management, analyst notes, human-approval containment actions, and `.md` report export.
8. **Detection Rule Laboratory** — Browse all 12 YAML rules, inspect `pySigma` validation & unit test results, and live-test rules against custom JSON events.
9. **ML Anomaly Explorer** — Isolation Forest + Robust Z-Score windows, per-feature contribution bars, and ML-vs-Rules benchmark table.
10. **System Settings** — Showcase reset/replay controls, defensive safety policy, and ingestion audit history.

> **Local Screenshot Capture**: Run `python scripts/capture_screenshots.py http://127.0.0.1:8000` (requires local Playwright) to save PNG captures of all 10 pages to `docs/screenshots/`.

---

## Security, Safety & Ethical Boundaries

- **Strictly Defensive**: Zero offensive tooling, zero public IP scanning, zero malware execution, zero credential harvesting.
- **Sanitized Synthetic Data**: All showcase IPs use RFC 5737 documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and RFC 2606 `.example` domains.
- **Human-in-the-Loop Containment**: SentinelX never performs automated destructive remediation; all containment actions are staged as recommendations requiring analyst approval.

---

## Limitations & Future Roadmap

- **Sigma Scope**: SentinelX implements an honest, documented Sigma subset (`contains`, `startswith`, `endswith`, `re`, `all`, numeric comparisons, boolean conditions, plus threshold/correlation extensions) and does not claim universal Sigma backend transpilation (Splunk/KQL/EQL).
- **Small-Window ML Sensitivity**: Unsupervised Isolation Forest exhibits higher false-positive sensitivity on small window populations; production deployment would pair periodic rolling baselines with analyst feedback suppression.
- **Future Work**: Live Sysmon/Zeek file-tailing collectors (opt-in local hosts only), OpenSearch/ClickHouse telemetry backend for multi-million-event scale, and STIX/TAXII 2.1 polling client.

---

## Documentation Index

- [Architecture & Common Event Model](docs/ARCHITECTURE.md)
- [Detection Rules Catalog & Sigma Capabilities](docs/DETECTION_RULES.md)
- [REST API Reference](docs/API.md)
- [Sample Exported Incident Report (INC-2026-001)](docs/sample_incident_report.md)
- [GitHub Actions CI Workflow Template](docs/ci-workflow.yml)
- [Resume & Technical Interview Preparation Kit](docs/INTERVIEW_PREP.md)
