# SentinelX REST API Reference

Base URL: `http://localhost:8000/api/v1`  
Interactive Swagger UI: `http://localhost:8000/docs`

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check |
| `GET` | `/overview` | SOC KPIs, hourly timeline, source mix, rule triggers, suspicious entities |
| `GET` | `/events` | Filterable Common Event Model explorer (`source_type`, `category`, `search`, `only_enriched`) |
| `POST` | `/ingest` | Parse, deduplicate, TI-enrich, and detect raw telemetry (`sysmon`, `linux_auth`, `suricata`, `zeek`, `auto`) |
| `POST` | `/demo/load?reset=true` | Replay Operation Midnight Pivot showcase simulation + STIX + ML + Case `INC-2026-001` |
| `GET` | `/alerts` | Filterable detection alerts queue (`severity`, `status`, `rule_id`) |
| `PATCH` | `/alerts/{id}/status` | Update alert triage status |
| `GET` | `/graph` | NetworkX Attack Correlation Graph in Cytoscape.js format + clusters + timeline |
| `GET` | `/graph/node-evidence` | Fetch exact underlying `SecurityEvent` records for a clicked graph node/edge |
| `GET` | `/mitre/coverage` | Enterprise MITRE ATT&CK v16.1 coverage matrix (rules vs active alerts) |
| `GET` | `/mitre/navigator-layer` | Download ATT&CK Navigator v4.5 JSON layer |
| `GET` | `/threat-intel/indicators` | List threat intelligence indicators with freshness decay |
| `POST` | `/threat-intel/indicators` | Add custom indicator and re-enrich telemetry |
| `POST` | `/threat-intel/stix-import` | Validate and import a STIX 2.1 JSON bundle |
| `GET` | `/cases` | List investigation cases |
| `POST` | `/cases` | Create investigation case linked to alerts |
| `PATCH` | `/cases/{id}` | Update case status, severity, or assignee |
| `POST` | `/cases/{id}/notes` | Append analyst investigation note |
| `GET` | `/cases/{id}/report` | Export Markdown + structured JSON incident investigation report |
| `GET` | `/rules` | List all YAML rules with `pySigma` status & unit test pass/fail results |
| `POST` | `/rules/test` | Live-test custom Sigma YAML rule against sample JSON events |
| `GET` | `/rules/benchmark` | Run unit tests + replay precision/recall/F1/FPR/latency benchmark |
| `GET` | `/ml/anomalies` | List Isolation Forest + Robust Z-Score behavioral windows & ML-vs-Rules metrics |
| `POST` | `/ml/run` | Re-train & score behavioral anomaly detector with configurable contamination |
| `GET` | `/system/status` | System config, safety policy, and ingestion audit history |
