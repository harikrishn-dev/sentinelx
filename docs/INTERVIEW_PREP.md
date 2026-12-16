# SentinelX — Resume & Technical Interview Preparation Kit

## 1. Professional Resume Project Description
**SentinelX — Intelligent Threat Detection, Attack Correlation & Incident Investigation Platform**  
*GitHub:* `https://github.com/harikrishn-dev/sentinelx` | *Stack:* Python, FastAPI, SQLAlchemy, pySigma, NetworkX, STIX 2.1, Scikit-learn, React, TypeScript, Tailwind CSS, Cytoscape.js, Docker

Designed and built a defensive, local-first Security Operations Center (SOC) platform that normalizes multi-source security telemetry (Windows Sysmon, Linux `auth.log`, Suricata EVE, Zeek JSON), executes Sigma-compatible and multi-stage correlation rules, maps coverage to MITRE ATT&CK v16.1, enriches indicators via STIX 2.1 bundles, scores behavioral anomalies with Isolation Forest + Robust Z-Score, and visualizes explainable attack chains in an interactive 10-page dark SOC console.

## 2. Four ATS-Friendly Resume Bullet Points
- Architected **SentinelX**, a full-stack defensive SOC platform (FastAPI, SQLAlchemy, React/TypeScript, Cytoscape.js) ingesting and normalizing Windows Sysmon, Linux `auth.log`, Suricata EVE, and Zeek JSON telemetry into a Common Event Model with SHA-256 deduplication and malformed-record quarantine.
- Engineered a **Sigma-compatible detection & multi-stage correlation engine** (`pySigma`-validated across 11/11 standard rules, 12 rules total) achieving **100% unit-test pass rate (23/23 fixtures)**, **1.00 replay precision**, **0.00% false-positive rate**, and **4.17 ms replay latency** across 256 labelled multi-stage intrusion events.
- Built a **NetworkX Attack Correlation Graph**, **MITRE ATT&CK v16.1 coverage matrix** with ATT&CK Navigator v4.5 JSON export, **STIX 2.1 threat-intelligence enrichment** with confidence/freshness decay, and an end-to-end case management & Markdown incident report workflow.
- Developed an explainable **Isolation Forest + Median/MAD Robust Z-Score** behavioral anomaly detector over 15-minute telemetry windows (11 engineered auth/network features), boosting window-level recall from **80.0% (rules only) to 100.0%** by catching a stealthy off-hours port-443 exfiltration window at **2.19% FPR**.

## 3. Technical Skills Demonstrated
- **Security & Detection Engineering**: Sigma YAML authoring, `pySigma` validation, sliding-window threshold rules, multi-stage entity correlation, MITRE ATT&CK v16.1 mapping & Navigator export, STIX 2.1 threat intelligence, SOC triage & case management.
- **Telemetry & Systems**: Windows Sysmon (XML/JSON), Linux Syslog/`auth.log`, Suricata EVE JSON, Zeek JSON (`conn`/`dns`/`http`), Common Event Model normalization.
- **Applied ML & Graph Analytics**: `NetworkX` MultiDiGraph correlation & connected-component clustering, `scikit-learn` Isolation Forest, `RobustScaler`, Median/MAD Robust Z-Score feature attribution, Precision/Recall/F1/FPR evaluation.
- **Full-Stack & DevOps**: Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2.x (SQLite/PostgreSQL), React 18, TypeScript, Tailwind CSS, `Cytoscape.js`, Pytest, Docker multi-stage builds, GitHub Actions CI.

---

## 4. 25 Technical Interview Questions & Answers

1. **Why did you build SentinelX after PipePulse and EvalGuard?**  
   PipePulse focused on data engineering (Medallion ETL, data contracts, drift) and EvalGuard focused on LLM/RAG evaluation and guardrails. SentinelX introduces defensive cybersecurity engineering: multi-source security telemetry, Sigma detection rules, graph-based attack correlation, MITRE ATT&CK coverage, STIX 2.1 enrichment, and behavioral ML for SOC investigations.
2. **How does your Common Event Model (CEM) handle differences between Sysmon, Linux auth, Suricata, and Zeek?**  
   Each parser maps source-specific fields (e.g., Sysmon `UtcTime`/`Image`/`DestinationIp`, Zeek `ts`/`id.orig_h`/`orig_bytes`, Suricata `alert.signature`) into canonical CEM columns while preserving the untouched original record in `raw_event` for forensic fidelity.
3. **How do you prevent duplicate alerts during historical replay or incremental ingestion?**  
   Every normalized event gets a deterministic SHA-256 `event_uid` computed from `(source_type, raw_event)`, and every alert gets a deterministic `alert_uid` computed from `(rule_id, group_key, sorted_event_ids)`. Re-ingesting the same file cleanly deduplicates both events and alerts.
4. **What happens when a log file contains corrupted or malformed lines?**  
   Parsers catch per-line/per-record exceptions, increment `malformed_count`, record the diagnostic error, and continue processing valid events so a single bad line never stalls SOC ingestion.
5. **What Sigma features does SentinelX support, and what does it NOT claim?**  
   It validates rules with `pySigma` (`SigmaRule.from_dict`) and natively executes `contains`, `contains|all`, `startswith`, `endswith`, `re`, numeric comparisons (`gt`/`lt`), boolean conditions (`and`/`or`/`not`, `1 of selection*`), plus SentinelX `threshold` and `correlation` extensions. It explicitly does not claim universal Sigma transpilation to Splunk SPL or KQL.
6. **Why did you use a sliding time window for threshold rules instead of fixed tumbling buckets?**  
   An attacker can straddle a fixed 5-minute clock boundary (e.g., 3 failures at 02:04:55 and 3 at 02:05:05) and evade a tumbling window. A sliding window catches any burst of `>= count` events within `timeframe_seconds`.
7. **How does your multi-stage correlation rule (`sx-012`) avoid false correlation?**  
   It requires at least 2 distinct high-severity rules firing within 1,800 seconds AND sharing at least one overlapping entity (`hosts`, `users`, `src_ips`, or `dst_ips`)—never linking unrelated hosts solely by timestamp proximity.
8. **Why do you include positive and negative test fixtures inside every YAML rule?**  
   Untested detections rot silently or cause alert fatigue. Embedding positive and negative fixtures lets `pytest` and GitHub Actions verify every rule's true-positive trigger and false-positive resistance on every commit.
9. **How is the Attack Correlation Graph constructed without creating misleading edges?**  
   Every edge in the `NetworkX` MultiDiGraph is materialized strictly from observed telemetry fields (`src_ip -> host`, `user -> process`, `process -> dst_ip`, `entity -> alert -> case`) and carries `event_ids`, `count`, `first_seen`, `last_seen`, and a human-readable `explanation`.
10. **What graph analytics do you compute beyond just rendering nodes?**  
    SentinelX computes node degree, undirected connected components (to group distinct suspicious activity clusters), and a unified chronological timeline across events and alerts, enabling analysts to inspect exact telemetry evidence per node or edge.
11. **How does MITRE ATT&CK integration work in SentinelX?**  
    Official Enterprise ATT&CK v16.1 tactics and techniques metadata are mapped against rule `attack.t*` tags and active alerts to generate a tactic-by-technique coverage matrix and export an official **ATT&CK Navigator v4.5 JSON layer**.
12. **Why does your Threat Intelligence module include freshness decay and uncertainty warnings?**  
    IPs and domains change ownership rapidly (shared CDNs, cloud IPs, dynamic pools). A TI match is an investigative lead—not automatic proof of compromise—so SentinelX decays effective confidence by indicator age (`fresh`/`aging`/`stale`/`expired`) and preserves source attribution.
13. **How do you parse STIX 2.1 bundles?**  
    SentinelX validates incoming JSON bundles with the official `stix2` Python library, extracts STIX pattern observables (`ipv4-addr`, `domain-name`, `url`, `file:hashes.'SHA-256'`, `MD5`), preserves external MITRE references, and re-enriches stored telemetry.
14. **Why did you choose Isolation Forest + Median/MAD Robust Z-Score instead of deep learning (e.g., LSTM/Autoencoder)?**  
    Tabular 15-minute behavioral aggregates over hundreds of windows are small-to-medium structured datasets where deep learning overfits and requires GPU tuning. Isolation Forest + Robust Z-Score is CPU-friendly, deterministic (`random_state=42`), fast, and directly explainable via per-feature deviations.
15. **Why use `RobustScaler` and Median/MAD instead of standard mean/std Z-score?**  
    Security telemetry is heavily right-skewed with extreme outliers (e.g., an 18.5 MB exfiltration spike). Mean and standard deviation are distorted by outliers, whereas median and MAD preserve a stable baseline of normal behavior.
16. **How do you explain *why* the ML model flagged a window?**  
    For every behavioral window, SentinelX computes per-feature Robust Z-scores against the population median/MAD and reports each top feature's observed value, baseline median, z-score, and relative contribution percentage.
17. **What did your ML vs. Rule-Based comparison actually reveal?**  
    On Operation Midnight Pivot (142 windows), Sigma rules achieved 100% precision and 0% FPR but 80% recall (4/5 malicious windows) because they missed a stealthy off-hours port-443 transfer (`10.24.10.88`). Isolation Forest + Robust Z-Score caught all 5/5 windows (100% recall, 1 ML-only catch) at 62.5% precision and 2.19% FPR—demonstrating why SOCs pair deterministic rules with behavioral ML.
18. **Why do you explicitly avoid claiming operational MTTD or MTTR?**  
    Operation Midnight Pivot is a synthetic replay scenario. Reporting replay latency (4.17 ms) as operational Mean Time to Detect would be misleading because real MTTD/MTTR depend on log shipping pipelines, analyst staffing, and containment processes.
19. **How does Case Management prevent destructive automated mistakes?**  
    All containment actions (isolating `win-fin-ws04`, revoking `ops_admin` sessions, blocking `198.51.100.77`) are modeled as `pending_human_approval` recommendations. SentinelX never executes automatic host isolation or firewall blocks without analyst authorization.
20. **How did you ensure the showcase dataset is ethical and safe to publish on GitHub?**  
    All external attacker/C2 IPs use RFC 5737 TEST-NET ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), internal IPs use RFC 1918 (`10.24.x.x`), domains use RFC 2606 `.example`, and zero real credentials or malware binaries exist in the repo.
21. **How does the architecture scale beyond SQLite if deployed for a larger team?**  
    Database access uses SQLAlchemy 2.x ORM with `SENTINELX_DATABASE_URL`, and `docker-compose.yml` includes a `postgres` profile so switching from SQLite to PostgreSQL requires only changing the connection string.
22. **How would you handle 100,000+ events per second in production?**  
    Replace synchronous SQLite writes with an event bus (Kafka/Redpanda), stateless parser workers, columnar/time-series storage (ClickHouse or OpenSearch), and incremental graph updates rather than full-table graph rebuilds.
23. **How do you prevent SQL injection or unsafe evaluation in the Rule Lab?**  
    All database queries use SQLAlchemy parameterized ORM filters, and the Sigma condition evaluator tokenizes boolean expressions strictly against `{and, or, not, (, )}` with empty `__builtins__`, blocking arbitrary code execution.
24. **What is the biggest limitation of your current ML anomaly detector?**  
    Small-window populations make unsupervised thresholds sensitive to normal administrative spikes (yielding 3 benign false positives out of 137 windows at `contamination=0.05`). Adding entity-specific rolling 7-day baselines and analyst feedback labels would reduce FPs further.
25. **How does SentinelX run smoothly on your Windows 11 Intel i5-120U (16 GB RAM, no GPU)?**  
    The entire stack runs in a single lightweight Python + static-React container using under ~250 MB RAM, scoring 256 events in 4.17 ms and training the 150-tree Isolation Forest in under 200 ms on CPU.

---

## 5. 5-Minute Live Interview Demonstration Script
1. **0:00–0:45 — Security Overview**: Launch `http://localhost:8000`. Highlight the 6 KPIs, hourly events-vs-alerts spike at 02:00 UTC, and explain that **Operation Midnight Pivot** is a clearly labelled synthetic multi-stage intrusion across Sysmon, Linux `auth.log`, Suricata, and Zeek.
2. **0:45–1:45 — Attack Correlation Graph**: Open **Attack Correlation Graph**. Show how `198.51.100.77` -> `bastion-lnx-01` -> `ops_admin` -> `win-fin-ws04` -> `powershell.exe` -> `203.0.113.42` -> `INC-2026-001` connect via telemetry-backed edges. Click a node to show exact underlying raw events in the Evidence Inspector.
3. **1:45–2:45 — Detection Rule Lab & MITRE ATT&CK**: Open **Detection Rule Lab** to show `pySigma ✓` badges, 100% unit-test pass rate, and live-test `sx-004-encoded-powershell`. Switch to **MITRE ATT&CK Coverage** and click **Export ATT&CK Navigator JSON (v4.5)**.
4. **2:45–3:45 — ML Anomaly Explorer**: Show the **ML vs. Rule-Based Comparison** table—point out the **ML-Only Catch** (`10.24.10.88` off-hours port-443 egress) and its per-feature contribution bars (`total_bytes_sent_kb`, `bytes_out_in_ratio`, `off_hours_ratio`).
5. **3:45–5:00 — Incident Investigation & Report Export**: Open **Incident Investigation** (`INC-2026-001`), add a live analyst note, point out the human-approval-required containment policy, and click **Export Incident Report (.md)** to finish the end-to-end SOC lifecycle.
