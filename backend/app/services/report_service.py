from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session

from app.models.db_models import DetectionAlert, InvestigationCase, SecurityEvent


def generate_incident_report(db: Session, case: InvestigationCase) -> dict[str, Any]:
    alerts = (
        db.query(DetectionAlert)
        .filter(DetectionAlert.case_id == case.id)
        .order_by(DetectionAlert.first_seen.asc())
        .all()
    )
    event_ids = sorted({eid for a in alerts for eid in (a.matched_event_ids or []) if isinstance(eid, int)})
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id.in_(event_ids))
        .order_by(SecurityEvent.timestamp.asc())
        .all()
        if event_ids
        else []
    )

    ti_hits = []
    for ev in events:
        for match in ev.enrichment_matches or []:
            ti_hits.append({"event_id": ev.id, "timestamp": ev.timestamp.isoformat(), **match})

    generated_at = datetime.now(timezone.utc).isoformat()
    lines = [
        f"# Incident Investigation Report — {case.case_number}",
        "",
        f"**Title:** {case.title}",
        f"**Severity:** {case.severity.upper()} | **Status:** {case.status} | **Assignee:** {case.assignee}",
        f"**Generated At:** {generated_at}",
        "",
        "## 1. Executive Summary",
        case.description or "No case description recorded.",
        "",
        "## 2. MITRE ATT&CK Techniques Observed",
        (", ".join(case.mitre_techniques) if case.mitre_techniques else "None mapped."),
        "",
        "## 3. Correlated Entities",
    ]
    for etype, vals in (case.related_entities or {}).items():
        lines.append(f"- **{etype}**: {', '.join(vals)}")

    lines.extend(["", f"## 4. Linked Detection Alerts ({len(alerts)})"])
    for a in alerts:
        lines.append(
            f"- **[{a.severity.upper()}] {a.rule_title}** (`{a.rule_id}`) — {a.explanation} "
            f"(First seen: {a.first_seen.isoformat()})"
        )

    lines.extend(["", f"## 5. Threat Intelligence Matches ({len(ti_hits)})"])
    if ti_hits:
        for hit in ti_hits[:20]:
            lines.append(
                f"- `{hit['value']}` ({hit['indicator_type']}) matched via **{hit['source_name']}** "
                f"(confidence: {hit['confidence']}%, freshness: {hit['freshness']}). "
                "*Note: TI matches require corroboration and do not independently prove compromise.*"
            )
    else:
        lines.append("- No external or local threat intelligence matches recorded for linked events.")

    lines.extend(["", f"## 6. Evidence Timeline ({len(events)} Events)"])
    for ev in events[:50]:
        lines.append(
            f"- `{ev.timestamp.isoformat()}` | `{ev.source_type}` | `{ev.event_action}` | "
            f"host={ev.host_name or '-'} user={ev.user_name or '-'} src={ev.src_ip or '-'} dst={ev.dst_ip or ev.domain or '-'}"
        )

    lines.extend(["", f"## 7. Analyst Notes ({len(case.notes)})"])
    for note in case.notes:
        lines.append(f"- **{note.author}** ({note.created_at.isoformat()}): {note.content}")

    lines.extend(["", "## 8. Recommended Containment Actions (Human Approval Required)"])
    for act in case.recommended_actions or []:
        lines.append(f"- [ ] {act.get('action')} *(Status: {act.get('status', 'pending_human_approval')})*")

    return {
        "case_number": case.case_number,
        "generated_at": generated_at,
        "markdown": "\n".join(lines),
        "structured": {
            "case": {
                "id": case.id,
                "case_number": case.case_number,
                "title": case.title,
                "severity": case.severity,
                "status": case.status,
                "assignee": case.assignee,
                "mitre_techniques": case.mitre_techniques,
                "related_entities": case.related_entities,
                "recommended_actions": case.recommended_actions,
            },
            "alert_count": len(alerts),
            "event_count": len(events),
            "ti_match_count": len(ti_hits),
            "note_count": len(case.notes),
        },
    }
