# SentinelX Architecture & Technical Design

## 1. System Overview
SentinelX is structured as a modular, CPU-friendly full-stack defensive SOC platform designed to run smoothly on an Intel Core i5 / 16 GB RAM workstation without GPU acceleration or paid SaaS dependencies.

- **Backend**: Python 3.11, FastAPI, SQLAlchemy 2.x (SQLite default, PostgreSQL supported via `SENTINELX_DATABASE_URL`), Pydantic v2.
- **Security & Analytics**: `pySigma` (rule validation), `NetworkX` (attack correlation graph & connected-component clustering), `stix2` (STIX 2.1 threat intelligence parsing), `scikit-learn` (Isolation Forest + RobustScaler + Median/MAD Robust Z-Score).
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, `Cytoscape.js` (interactive graph visualization), `lucide-react`.

## 2. Common Event Model (CEM v1.0)
All four supported telemetry parsers (`sysmon`, `linux_auth`, `suricata`, `zeek`) normalize heterogeneous logs into a unified `SecurityEvent` schema while preserving the complete original record in `raw_event` (JSON):

- **Identity & Provenance**: `event_uid` (deterministic SHA-256 for incremental deduplication), `timestamp` (UTC), `source_type`, `event_category`, `event_action`, `outcome`, `severity`, `is_simulated`.
- **Entities**: `host_name`, `user_name`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `process_name`, `process_id`, `parent_process_name`, `command_line`, `domain`, `url`, `file_hash`, `file_path`.
- **Network Telemetry**: `bytes_sent`, `bytes_received`, `event_code`.
- **Enrichment**: `enrichment_matches` (list of TI indicator matches with source attribution, confidence, freshness tier, and uncertainty caveats).

## 3. Detection & Correlation Pipeline
1. **Parse & Quarantine**: Records failing schema/timestamp parsing are counted in `IngestionRun.events_malformed` rather than crashing the batch.
2. **Threat Intelligence Enrichment**: Normalized `src_ip`, `dst_ip`, `domain`, `url`, and `file_hash` values are matched against active `ThreatIndicator` rows with time-based freshness decay (`fresh` <= 30d, `aging` <= 90d, `stale` <= 180d, `expired` > 180d).
3. **Pass 1 (Single-Event & Threshold Rules)**: YAML rules evaluate field modifiers and boolean conditions; threshold rules apply a sliding time window (`timeframe_seconds`) grouped by entity keys (`group_by`).
4. **Pass 2 (Multi-Stage Correlation)**: Correlation rules cluster distinct triggered rules sharing at least one entity (`hosts`, `users`, `src_ips`, `dst_ips`) within `timeframe_seconds` (e.g., 1800s).

## 4. Attack Correlation Graph (`NetworkX` -> `Cytoscape.js`)
Nodes represent 8 typed security objects: `ip`, `host`, `user`, `process`, `domain`, `file_hash`, `alert`, `case`.
Every directed edge is backed by concrete observed event IDs or alert/case links (`authenticated_to`, `active_on`, `targeted_user`, `executed`, `connected_to`, `queried_domain`, `associated_hash`, `triggered_alert`, `assigned_to_case`). Undirected connected components identify discrete suspicious activity clusters.

## 5. ML Behavioral Anomaly Detection
Telemetry is aggregated into 15-minute behavioral windows per `(src_ip or host_name)` across 11 features:
`event_count`, `failed_auth_count`, `failed_auth_ratio`, `unique_users_targeted`, `unique_dst_ips`, `unique_domains`, `nxdomain_ratio`, `total_bytes_sent_kb`, `bytes_out_in_ratio`, `rare_port_ratio`, `off_hours_ratio`.

An **Isolation Forest** (`n_estimators=150`, `random_state=42`) is combined with a **Median/MAD Robust Z-Score** baseline (`combined = 0.65 * IF_norm + 0.35 * Z_norm`). Per-feature deviation percentages explain *why* each anomalous window was flagged.
