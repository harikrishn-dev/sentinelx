from datetime import datetime, timezone
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.correlation.graph_engine import build_attack_graph
from app.detection.engine import evaluate_rules, match_rule_on_event
from app.detection.evaluator import benchmark_detection_replay, run_rule_unit_tests
from app.detection.sigma_compat import (
    SUPPORTED_SIGMA_CAPABILITIES,
    load_rules_from_dir,
    parse_rule_yaml,
)
from app.mitre.attack_service import MitreAttackService
from app.ml.anomaly_detector import compute_ml_vs_rule_metrics, run_ml_anomaly_detection
from app.models.db_models import (
    CaseNote,
    DetectionAlert,
    IngestionRun,
    InvestigationCase,
    MLAnomalyRecord,
    SecurityEvent,
    ThreatIndicator,
)
from app.models.schemas import (
    AlertStatusUpdateRequest,
    CaseCreateRequest,
    CaseNoteCreateRequest,
    CaseUpdateRequest,
    IndicatorCreateRequest,
    IngestRequest,
    RuleTestRequest,
    StixImportRequest,
)
from app.services.ingestion_service import (
    ingest_payload,
    load_showcase_scenario,
    run_detection_on_store,
)
from app.services.report_service import generate_incident_report
from app.threat_intel.enrichment import (
    compute_freshness,
    enrich_events_with_threat_intel,
    import_stix_bundle,
)

router = APIRouter(prefix="/api/v1")
mitre_service = MitreAttackService(settings.data_dir / "mitre" / "attack_enterprise_subset.json")

VALID_CASE_STATUSES = {"New", "Investigating", "Escalated", "Resolved", "False Positive"}


def _serialize_event(ev: SecurityEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "event_uid": ev.event_uid,
        "timestamp": ev.timestamp.isoformat(),
        "source_type": ev.source_type,
        "event_category": ev.event_category,
        "event_action": ev.event_action,
        "outcome": ev.outcome,
        "severity": ev.severity,
        "host_name": ev.host_name,
        "user_name": ev.user_name,
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "protocol": ev.protocol,
        "process_name": ev.process_name,
        "process_id": ev.process_id,
        "parent_process_name": ev.parent_process_name,
        "command_line": ev.command_line,
        "domain": ev.domain,
        "url": ev.url,
        "file_hash": ev.file_hash,
        "file_path": ev.file_path,
        "bytes_sent": ev.bytes_sent,
        "bytes_received": ev.bytes_received,
        "event_code": ev.event_code,
        "scenario_tag": ev.scenario_tag,
        "is_simulated": ev.is_simulated,
        "enrichment_matches": ev.enrichment_matches or [],
        "raw_event": ev.raw_event or {},
    }


def _serialize_alert(a: DetectionAlert) -> dict[str, Any]:
    return {
        "id": a.id,
        "alert_uid": a.alert_uid,
        "rule_id": a.rule_id,
        "rule_title": a.rule_title,
        "severity": a.severity,
        "confidence": a.confidence,
        "status": a.status,
        "description": a.description,
        "explanation": a.explanation,
        "detection_type": a.detection_type,
        "mitre_tactics": a.mitre_tactics or [],
        "mitre_techniques": a.mitre_techniques or [],
        "matched_event_ids": a.matched_event_ids or [],
        "entities": a.entities or {},
        "false_positive_notes": a.false_positive_notes,
        "first_seen": a.first_seen.isoformat(),
        "last_seen": a.last_seen.isoformat(),
        "case_id": a.case_id,
    }


def _serialize_case(c: InvestigationCase) -> dict[str, Any]:
    return {
        "id": c.id,
        "case_number": c.case_number,
        "title": c.title,
        "description": c.description,
        "severity": c.severity,
        "status": c.status,
        "assignee": c.assignee,
        "mitre_techniques": c.mitre_techniques or [],
        "related_entities": c.related_entities or {},
        "recommended_actions": c.recommended_actions or [],
        "alert_count": len(c.alerts),
        "alerts": [_serialize_alert(a) for a in c.alerts],
        "notes": [
            {"id": n.id, "author": n.author, "content": n.content, "created_at": n.created_at.isoformat()}
            for n in sorted(c.notes, key=lambda x: x.created_at.replace(tzinfo=None))
        ],
        "created_at": c.created_at.isoformat(),
        "updated_at": c.updated_at.isoformat(),
    }


@router.get("/health")
def health_check():
    return {"status": "healthy", "service": settings.app_name, "version": settings.app_version}


@router.get("/overview")
def get_security_overview(db: Session = Depends(get_db)):
    total_events = db.query(func.count(SecurityEvent.id)).scalar() or 0
    total_alerts = db.query(func.count(DetectionAlert.id)).scalar() or 0
    crit_high_alerts = (
        db.query(func.count(DetectionAlert.id))
        .filter(DetectionAlert.severity.in_(["critical", "high"]))
        .scalar()
        or 0
    )
    open_cases = (
        db.query(func.count(InvestigationCase.id))
        .filter(InvestigationCase.status.in_(["New", "Investigating", "Escalated"]))
        .scalar()
        or 0
    )
    ml_anomalies = db.query(func.count(MLAnomalyRecord.id)).filter(MLAnomalyRecord.is_anomalous == True).scalar() or 0  # noqa: E712
    ti_indicators = db.query(func.count(ThreatIndicator.id)).filter(ThreatIndicator.is_active == True).scalar() or 0  # noqa: E712

    source_rows = db.query(SecurityEvent.source_type, func.count(SecurityEvent.id)).group_by(SecurityEvent.source_type).all()
    by_source = {src: cnt for src, cnt in source_rows}

    sev_rows = db.query(DetectionAlert.severity, func.count(DetectionAlert.id)).group_by(DetectionAlert.severity).all()
    alerts_by_severity = {sev: cnt for sev, cnt in sev_rows}

    rule_rows = (
        db.query(DetectionAlert.rule_id, DetectionAlert.rule_title, DetectionAlert.severity, func.count(DetectionAlert.id))
        .group_by(DetectionAlert.rule_id, DetectionAlert.rule_title, DetectionAlert.severity)
        .order_by(desc(func.count(DetectionAlert.id)))
        .limit(10)
        .all()
    )
    rule_performance = [
        {"rule_id": rid, "rule_title": title, "severity": sev, "alert_count": cnt}
        for rid, title, sev, cnt in rule_rows
    ]

    alerts = db.query(DetectionAlert).all()
    entity_counts: dict[tuple[str, str], int] = {}
    for a in alerts:
        for etype, vals in (a.entities or {}).items():
            for v in vals:
                key = (etype, v)
                entity_counts[key] = entity_counts.get(key, 0) + 1
    suspicious_entities = [
        {"entity_type": k[0], "value": k[1], "alert_hits": cnt}
        for k, cnt in sorted(entity_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    ]

    events = db.query(SecurityEvent.timestamp, SecurityEvent.severity, SecurityEvent.source_type).order_by(SecurityEvent.timestamp.asc()).all()
    buckets: dict[str, dict[str, Any]] = {}
    for ts, _sev, _src in events:
        b = ts.strftime("%Y-%m-%d %H:00")
        if b not in buckets:
            buckets[b] = {"bucket": b, "events": 0, "alerts": 0}
        buckets[b]["events"] += 1
    for a in alerts:
        b = a.first_seen.strftime("%Y-%m-%d %H:00")
        if b not in buckets:
            buckets[b] = {"bucket": b, "events": 0, "alerts": 0}
        buckets[b]["alerts"] += 1
    timeline = [buckets[k] for k in sorted(buckets)]

    recent_alerts = db.query(DetectionAlert).order_by(desc(DetectionAlert.first_seen)).limit(6).all()

    return {
        "kpis": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "critical_high_alerts": crit_high_alerts,
            "open_investigations": open_cases,
            "ml_anomalies_flagged": ml_anomalies,
            "active_threat_indicators": ti_indicators,
        },
        "events_by_source": by_source,
        "alerts_by_severity": alerts_by_severity,
        "rule_performance": rule_performance,
        "suspicious_entities": suspicious_entities,
        "activity_timeline": timeline,
        "recent_alerts": [_serialize_alert(a) for a in recent_alerts],
    }


@router.get("/events")
def list_events(
    source_type: str | None = None,
    category: str | None = None,
    search: str | None = None,
    only_enriched: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityEvent)
    if source_type:
        q = q.filter(SecurityEvent.source_type == source_type)
    if category:
        q = q.filter(SecurityEvent.event_category == category)
    if search:
        like = f"%{search}%"
        q = q.filter(
            (SecurityEvent.host_name.ilike(like))
            | (SecurityEvent.user_name.ilike(like))
            | (SecurityEvent.src_ip.ilike(like))
            | (SecurityEvent.dst_ip.ilike(like))
            | (SecurityEvent.domain.ilike(like))
            | (SecurityEvent.process_name.ilike(like))
            | (SecurityEvent.command_line.ilike(like))
            | (SecurityEvent.event_action.ilike(like))
        )
    all_rows = q.order_by(desc(SecurityEvent.timestamp)).all()
    if only_enriched:
        all_rows = [e for e in all_rows if e.enrichment_matches]
    total = len(all_rows)
    page = all_rows[offset : offset + limit]
    return {"total": total, "items": [_serialize_event(e) for e in page]}


@router.post("/ingest")
def ingest_telemetry_endpoint(req: IngestRequest, db: Session = Depends(get_db)):
    try:
        return ingest_payload(
            db=db,
            source_type=req.source_type,
            payload=req.payload,
            source_name=req.source_name,
            scenario_tag=req.scenario_tag,
            is_simulated=req.is_simulated,
            run_detection=req.run_detection,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/demo/load")
def load_demo_endpoint(reset: bool = False, db: Session = Depends(get_db)):
    return load_showcase_scenario(db, reset_first=reset)


@router.get("/alerts")
def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    rule_id: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(DetectionAlert)
    if severity:
        q = q.filter(DetectionAlert.severity == severity.lower())
    if status:
        q = q.filter(DetectionAlert.status == status)
    if rule_id:
        q = q.filter(DetectionAlert.rule_id == rule_id)
    rows = q.order_by(desc(DetectionAlert.first_seen)).all()
    return {"total": len(rows), "items": [_serialize_alert(a) for a in rows]}


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, req: AlertStatusUpdateRequest, db: Session = Depends(get_db)):
    if req.status not in VALID_CASE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Choose from {sorted(VALID_CASE_STATUSES)}")
    alert = db.query(DetectionAlert).filter(DetectionAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = req.status
    db.commit()
    return _serialize_alert(alert)


@router.get("/graph")
def get_attack_graph(
    only_alert_linked: bool = True,
    case_id: int | None = None,
    db: Session = Depends(get_db),
):
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()
    alerts = db.query(DetectionAlert).order_by(DetectionAlert.first_seen.asc()).all()
    cases = db.query(InvestigationCase).all()
    return build_attack_graph(events, alerts, cases, only_alert_linked=only_alert_linked, case_id=case_id)


@router.get("/graph/node-evidence")
def get_node_evidence(event_ids: str = "", db: Session = Depends(get_db)):
    ids = [int(x) for x in event_ids.split(",") if x.strip().isdigit()]
    if not ids:
        return {"events": []}
    evs = db.query(SecurityEvent).filter(SecurityEvent.id.in_(ids)).order_by(SecurityEvent.timestamp.asc()).all()
    return {"events": [_serialize_event(e) for e in evs]}


@router.get("/mitre/coverage")
def get_mitre_coverage(db: Session = Depends(get_db)):
    rules = load_rules_from_dir(settings.rules_dir)
    alerts = db.query(DetectionAlert).all()
    return mitre_service.build_coverage_matrix(rules, alerts)


@router.get("/mitre/navigator-layer")
def export_mitre_navigator_layer(db: Session = Depends(get_db)):
    rules = load_rules_from_dir(settings.rules_dir)
    alerts = db.query(DetectionAlert).all()
    return mitre_service.export_navigator_layer(rules, alerts)


@router.get("/threat-intel/indicators")
def list_indicators(indicator_type: str | None = None, db: Session = Depends(get_db)):
    q = db.query(ThreatIndicator)
    if indicator_type:
        q = q.filter(ThreatIndicator.indicator_type == indicator_type.lower())
    rows = q.order_by(desc(ThreatIndicator.confidence)).all()
    items = []
    for ind in rows:
        freshness, decay = compute_freshness(ind.last_updated)
        items.append(
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "threat_type": ind.threat_type,
                "source_name": ind.source_name,
                "source_reference": ind.source_reference,
                "confidence": ind.confidence,
                "effective_confidence": round(ind.confidence * decay, 1),
                "freshness": freshness,
                "severity": ind.severity,
                "description": ind.description,
                "mitre_techniques": ind.mitre_techniques or [],
                "stix_id": ind.stix_id,
                "last_updated": ind.last_updated.isoformat(),
                "is_active": ind.is_active,
            }
        )
    return {"total": len(items), "items": items}


@router.post("/threat-intel/indicators")
def create_indicator(req: IndicatorCreateRequest, db: Session = Depends(get_db)):
    ind = ThreatIndicator(
        indicator_type=req.indicator_type.lower(),
        value=req.value.strip().lower(),
        threat_type=req.threat_type,
        source_name=req.source_name,
        source_reference=req.source_reference,
        confidence=req.confidence,
        severity=req.severity.lower(),
        description=req.description,
        mitre_techniques=req.mitre_techniques,
        first_seen=datetime.now(timezone.utc),
        last_updated=datetime.now(timezone.utc),
        is_active=True,
    )
    db.add(ind)
    db.commit()
    db.refresh(ind)
    events = db.query(SecurityEvent).all()
    enrich_summary = enrich_events_with_threat_intel(db, events)
    return {"id": ind.id, "value": ind.value, "enrichment_refresh": enrich_summary}


@router.post("/threat-intel/stix-import")
def import_stix_endpoint(req: StixImportRequest, db: Session = Depends(get_db)):
    res = import_stix_bundle(db, req.bundle, source_name=req.source_name)
    events = db.query(SecurityEvent).all()
    enrich_summary = enrich_events_with_threat_intel(db, events)
    return {**res, "enrichment_refresh": enrich_summary}


@router.get("/cases")
def list_cases(status: str | None = None, db: Session = Depends(get_db)):
    q = db.query(InvestigationCase)
    if status:
        q = q.filter(InvestigationCase.status == status)
    rows = q.order_by(desc(InvestigationCase.updated_at)).all()
    return {"total": len(rows), "items": [_serialize_case(c) for c in rows]}


@router.post("/cases")
def create_case(req: CaseCreateRequest, db: Session = Depends(get_db)):
    count = db.query(func.count(InvestigationCase.id)).scalar() or 0
    case_num = f"INC-2026-{count + 1:03d}"
    alerts = db.query(DetectionAlert).filter(DetectionAlert.id.in_(req.alert_ids)).all() if req.alert_ids else []
    techniques = sorted({t for a in alerts for t in (a.mitre_techniques or [])})
    entities: dict[str, set[str]] = {}
    for a in alerts:
        for k, vals in (a.entities or {}).items():
            entities.setdefault(k, set()).update(vals)

    case = InvestigationCase(
        case_number=case_num,
        title=req.title,
        description=req.description,
        severity=req.severity.lower(),
        status="New",
        assignee=req.assignee,
        mitre_techniques=techniques,
        related_entities={k: sorted(v) for k, v in entities.items()},
        recommended_actions=[
            {"action": "Review correlated timeline and confirm indicator scope", "status": "pending_human_approval", "simulated": True}
        ],
    )
    db.add(case)
    db.flush()
    for a in alerts:
        a.case_id = case.id
        a.status = "Investigating"
    db.commit()
    db.refresh(case)
    return _serialize_case(case)


@router.patch("/cases/{case_id}")
def update_case(case_id: int, req: CaseUpdateRequest, db: Session = Depends(get_db)):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found")
    if req.status is not None:
        if req.status not in VALID_CASE_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {sorted(VALID_CASE_STATUSES)}")
        case.status = req.status
        for a in case.alerts:
            a.status = req.status
    if req.severity is not None:
        case.severity = req.severity.lower()
    if req.assignee is not None:
        case.assignee = req.assignee
    if req.title is not None:
        case.title = req.title
    if req.description is not None:
        case.description = req.description
    db.commit()
    db.refresh(case)
    return _serialize_case(case)


@router.post("/cases/{case_id}/notes")
def add_case_note(case_id: int, req: CaseNoteCreateRequest, db: Session = Depends(get_db)):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found")
    note = CaseNote(case_id=case.id, author=req.author, content=req.content)
    db.add(note)
    db.commit()
    db.refresh(case)
    return _serialize_case(case)


@router.get("/cases/{case_id}/report")
def export_case_report(case_id: int, db: Session = Depends(get_db)):
    case = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Investigation case not found")
    return generate_incident_report(db, case)


@router.get("/rules")
def list_rules():
    rules = load_rules_from_dir(settings.rules_dir)
    unit_tests = run_rule_unit_tests(rules)
    pass_map = {r["rule_id"]: r for r in unit_tests["rule_results"]}
    items = []
    for r in rules:
        tinfo = pass_map.get(r.id, {})
        items.append(
            {
                "id": r.id,
                "title": r.title,
                "status": r.status,
                "level": r.level,
                "description": r.description,
                "author": r.author,
                "logsource": r.logsource,
                "mitre_tactics": r.mitre_tactics,
                "mitre_techniques": r.mitre_techniques,
                "falsepositives": r.falsepositives,
                "has_threshold": bool(r.threshold),
                "has_correlation": bool(r.correlation),
                "pysigma_valid": r.pysigma_valid,
                "pysigma_notes": r.pysigma_notes,
                "source_file": r.source_file,
                "raw_yaml": r.raw_yaml,
                "test_summary": tinfo,
            }
        )
    return {
        "total": len(items),
        "sigma_capabilities": SUPPORTED_SIGMA_CAPABILITIES,
        "unit_test_summary": {
            "total_test_cases": unit_tests["total_test_cases"],
            "passed_test_cases": unit_tests["passed_test_cases"],
            "pass_rate": unit_tests["pass_rate"],
        },
        "items": items,
    }


@router.post("/rules/test")
def test_rule_endpoint(req: RuleTestRequest):
    try:
        rule = parse_rule_yaml(req.rule_yaml, source_file="<rule-lab>")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid rule YAML: {exc}")

    if rule.threshold:
        alerts = evaluate_rules([rule], req.sample_events)
        return {
            "rule_id": rule.id,
            "pysigma_valid": rule.pysigma_valid,
            "pysigma_notes": rule.pysigma_notes,
            "mode": "threshold",
            "alerts_triggered": len(alerts),
            "matches": [
                {"index": i, "matched": bool(alerts), "reasons": [alerts[0]["explanation"]] if alerts else []}
                for i in range(len(req.sample_events))
            ],
        }

    matches = []
    for idx, ev in enumerate(req.sample_events):
        ok, reasons = match_rule_on_event(rule, ev)
        matches.append({"index": idx, "matched": ok, "reasons": reasons})
    return {
        "rule_id": rule.id,
        "pysigma_valid": rule.pysigma_valid,
        "pysigma_notes": rule.pysigma_notes,
        "mode": "single_event",
        "alerts_triggered": sum(1 for m in matches if m["matched"]),
        "matches": matches,
    }


@router.get("/rules/benchmark")
def benchmark_rules_endpoint(db: Session = Depends(get_db)):
    rules = load_rules_from_dir(settings.rules_dir)
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()
    unit_tests = run_rule_unit_tests(rules)
    replay_bench = benchmark_detection_replay(rules, events)
    return {"unit_tests": unit_tests, "replay_benchmark": replay_bench}


@router.get("/ml/anomalies")
def list_ml_anomalies(only_anomalous: bool = False, db: Session = Depends(get_db)):
    q = db.query(MLAnomalyRecord)
    if only_anomalous:
        q = q.filter(MLAnomalyRecord.is_anomalous == True)  # noqa: E712
    all_records = db.query(MLAnomalyRecord).all()
    rows = q.order_by(desc(MLAnomalyRecord.combined_anomaly_score)).all()
    comparison = compute_ml_vs_rule_metrics(all_records)
    return {
        "total_windows": len(all_records),
        "anomalies_flagged": sum(1 for r in all_records if r.is_anomalous),
        "comparison": comparison,
        "items": [
            {
                "id": r.id,
                "entity_type": r.entity_type,
                "entity_key": r.entity_key,
                "window_start": r.window_start.isoformat(),
                "window_end": r.window_end.isoformat(),
                "isolation_forest_score": r.isolation_forest_score,
                "robust_z_score": r.robust_z_score,
                "combined_anomaly_score": r.combined_anomaly_score,
                "is_anomalous": r.is_anomalous,
                "features": r.features,
                "feature_contributions": r.feature_contributions,
                "related_event_ids": r.related_event_ids,
                "matched_by_rules": r.matched_by_rules,
                "ground_truth_anomalous": r.ground_truth_anomalous,
            }
            for r in rows
        ],
    }


@router.post("/ml/run")
def run_ml_endpoint(contamination: float = 0.05, window_minutes: int = 15, db: Session = Depends(get_db)):
    return run_ml_anomaly_detection(db, contamination=contamination, window_minutes=window_minutes)


@router.get("/system/status")
def get_system_status(db: Session = Depends(get_db)):
    runs = db.query(IngestionRun).order_by(desc(IngestionRun.created_at)).limit(20).all()
    return {
        "app_name": settings.app_name,
        "version": settings.app_version,
        "database_backend": "sqlite" if settings.resolved_database_url.startswith("sqlite") else "postgresql",
        "sigma_capabilities": SUPPORTED_SIGMA_CAPABILITIES,
        "safety_policy": {
            "defensive_only": True,
            "automated_destructive_remediation": False,
            "simulated_response_approval_required": True,
            "external_ti_required": False,
        },
        "ingestion_runs": [
            {
                "id": r.id,
                "source_name": r.source_name,
                "source_type": r.source_type,
                "events_parsed": r.events_parsed,
                "events_inserted": r.events_inserted,
                "events_deduplicated": r.events_deduplicated,
                "events_malformed": r.events_malformed,
                "alerts_generated": r.alerts_generated,
                "duration_ms": r.duration_ms,
                "is_simulated": r.is_simulated,
                "created_at": r.created_at.isoformat(),
            }
            for r in runs
        ],
    }


@router.post("/system/run-detection")
def trigger_detection_endpoint(db: Session = Depends(get_db)):
    created = run_detection_on_store(db)
    return {"alerts_created": created}
