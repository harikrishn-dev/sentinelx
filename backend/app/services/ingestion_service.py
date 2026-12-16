import json
import time
from typing import Any
from sqlalchemy.orm import Session

from app.core.config import settings
from app.detection.engine import evaluate_rules
from app.detection.sigma_compat import load_rules_from_dir
from app.ml.anomaly_detector import run_ml_anomaly_detection
from app.models.db_models import (
    CaseNote,
    DetectionAlert,
    IngestionRun,
    InvestigationCase,
    SecurityEvent,
)
from app.parsers.registry import parse_telemetry
from app.threat_intel.enrichment import enrich_events_with_threat_intel, import_stix_bundle


def ingest_payload(
    db: Session,
    source_type: str,
    payload: str | list[dict[str, Any]],
    source_name: str = "manual_upload",
    scenario_tag: str | None = None,
    is_simulated: bool = True,
    run_detection: bool = True,
) -> dict[str, Any]:
    start = time.perf_counter()
    resolved_type, parsed = parse_telemetry(
        source_type=source_type,
        payload=payload,
        scenario_tag=scenario_tag,
        is_simulated=is_simulated,
    )

    existing_uids = {
        row[0]
        for row in db.query(SecurityEvent.event_uid)
        .filter(SecurityEvent.event_uid.in_([e.event_uid for e in parsed.events]))
        .all()
    } if parsed.events else set()

    inserted_objs: list[SecurityEvent] = []
    deduplicated = 0

    for ev in parsed.events:
        if ev.event_uid in existing_uids:
            deduplicated += 1
            continue
        existing_uids.add(ev.event_uid)
        db_ev = SecurityEvent(**ev.model_dump())
        db.add(db_ev)
        inserted_objs.append(db_ev)

    db.commit()
    for obj in inserted_objs:
        db.refresh(obj)

    ti_summary = enrich_events_with_threat_intel(db, inserted_objs) if inserted_objs else {"enriched_events": 0, "total_matches": 0}

    alerts_created = 0
    if run_detection:
        alerts_created = run_detection_on_store(db)

    duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
    run = IngestionRun(
        source_name=source_name,
        source_type=resolved_type,
        events_parsed=len(parsed.events),
        events_inserted=len(inserted_objs),
        events_deduplicated=deduplicated,
        events_malformed=parsed.malformed_count,
        alerts_generated=alerts_created,
        duration_ms=duration_ms,
        is_simulated=is_simulated,
    )
    db.add(run)
    db.commit()

    return {
        "source_type": resolved_type,
        "source_name": source_name,
        "events_parsed": len(parsed.events),
        "events_inserted": len(inserted_objs),
        "events_deduplicated": deduplicated,
        "events_malformed": parsed.malformed_count,
        "parse_errors": parsed.errors[:10],
        "threat_intel": ti_summary,
        "alerts_generated": alerts_created,
        "duration_ms": duration_ms,
    }


def run_detection_on_store(db: Session) -> int:
    rules = load_rules_from_dir(settings.rules_dir)
    all_events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()
    if not all_events:
        return 0

    generated = evaluate_rules(rules, all_events)
    existing_uids = {row[0] for row in db.query(DetectionAlert.alert_uid).all()}

    created = 0
    for alert_data in generated:
        if alert_data["alert_uid"] in existing_uids:
            continue
        existing_uids.add(alert_data["alert_uid"])
        db.add(DetectionAlert(**alert_data))
        created += 1
    db.commit()
    return created


def load_showcase_scenario(db: Session, reset_first: bool = False) -> dict[str, Any]:
    if reset_first:
        db.query(CaseNote).delete()
        db.query(DetectionAlert).delete()
        db.query(InvestigationCase).delete()
        db.query(SecurityEvent).delete()
        db.query(IngestionRun).delete()
        db.commit()

    stix_path = settings.data_dir / "stix" / "sample_threat_intel.json"
    stix_summary = {"imported": 0, "stix_validated": False}
    if stix_path.exists():
        bundle = json.loads(stix_path.read_text(encoding="utf-8"))
        stix_summary = import_stix_bundle(db, bundle, source_name="SentinelX Simulated STIX 2.1 Feed")

    scenario_dir = settings.data_dir / "scenarios" / "operation_midnight_pivot"
    sources = [
        ("linux_auth", scenario_dir / "linux_auth.log"),
        ("sysmon", scenario_dir / "sysmon_events.json"),
        ("suricata", scenario_dir / "suricata_eve.json"),
        ("zeek", scenario_dir / "zeek_conn_dns.json"),
    ]
    ingestion_results = []
    for stype, path in sources:
        if path.exists():
            res = ingest_payload(
                db=db,
                source_type=stype,
                payload=path.read_text(encoding="utf-8"),
                source_name=f"simulation:{path.name}",
                scenario_tag="operation_midnight_pivot",
                is_simulated=True,
                run_detection=False,
            )
            ingestion_results.append(res)

    alerts_created = run_detection_on_store(db)
    ml_summary = run_ml_anomaly_detection(db, contamination=0.05, window_minutes=15, random_state=42)

    existing_case = db.query(InvestigationCase).filter(InvestigationCase.case_number == "INC-2026-001").first()
    if not existing_case:
        high_alerts = (
            db.query(DetectionAlert)
            .filter(DetectionAlert.severity.in_(["critical", "high"]))
            .order_by(DetectionAlert.first_seen.asc())
            .all()
        )
        techniques = sorted({t for a in high_alerts for t in (a.mitre_techniques or [])})
        merged_entities: dict[str, set[str]] = {}
        for a in high_alerts:
            for k, vals in (a.entities or {}).items():
                merged_entities.setdefault(k, set()).update(vals)

        case = InvestigationCase(
            case_number="INC-2026-001",
            title="[SIMULATION] Operation Midnight Pivot — SSH Brute Force, Privilege Escalation & C2 Beaconing",
            description=(
                "Simulated multi-stage intrusion scenario demonstrating end-to-end SOC triage: "
                "external SSH credential brute force from 198.51.100.77 against bastion-lnx-01, "
                "unauthorized sudo privilege escalation, lateral pivot to win-fin-ws04 with encoded PowerShell "
                "execution, DNS tunneling/C2 resolution to c2-sync.malicious-sim.example, and outbound exfiltration."
            ),
            severity="critical",
            status="Investigating",
            assignee="Harikrishnaa S (SOC Tier-2)",
            mitre_techniques=techniques,
            related_entities={k: sorted(v) for k, v in merged_entities.items()},
            recommended_actions=[
                {"action": "Isolate host win-fin-ws04 from corporate VLAN", "status": "pending_human_approval", "simulated": True},
                {"action": "Reset credentials and revoke active SSH sessions for account ops_admin", "status": "pending_human_approval", "simulated": True},
                {"action": "Add 198.51.100.77 and 203.0.113.42 to perimeter firewall watch/block list", "status": "pending_human_approval", "simulated": True},
                {"action": "Sinkhole domain c2-sync.malicious-sim.example at internal DNS resolver", "status": "pending_human_approval", "simulated": True},
            ],
        )
        db.add(case)
        db.flush()
        for a in high_alerts:
            a.case_id = case.id
            a.status = "Investigating"
        db.add(
            CaseNote(
                case_id=case.id,
                author="SOC Tier-2 Analyst",
                content=(
                    "Initial triage complete. Correlated SSH brute force on bastion-lnx-01 with subsequent "
                    "encoded PowerShell execution on win-fin-ws04 and Suricata/Zeek C2 traffic to 203.0.113.42. "
                    "All containment recommendations are staged for human approval (no automated destructive action)."
                ),
            )
        )
        db.commit()
        case_number = case.case_number
    else:
        case_number = existing_case.case_number

    return {
        "scenario": "operation_midnight_pivot",
        "is_simulated": True,
        "stix_import": stix_summary,
        "ingestion": ingestion_results,
        "alerts_created": alerts_created,
        "ml_summary": ml_summary,
        "case_number": case_number,
    }
