from datetime import datetime, timezone
import re
from typing import Any
from sqlalchemy.orm import Session

from app.models.db_models import SecurityEvent, ThreatIndicator

try:
    import stix2
    STIX2_AVAILABLE = True
except Exception:
    stix2 = None
    STIX2_AVAILABLE = False

STIX_PATTERN_PATTERNS = [
    ("ip", re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("domain", re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("url", re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("sha256", re.compile(r"file:hashes\.'SHA-256'\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("md5", re.compile(r"file:hashes\.MD5\s*=\s*'([^']+)'", re.IGNORECASE)),
]


def compute_freshness(last_updated: datetime | None) -> tuple[str, float]:
    if not last_updated:
        return "unknown", 0.6
    ts = last_updated if last_updated.tzinfo else last_updated.replace(tzinfo=timezone.utc)
    age_days = max(0.0, (datetime.now(timezone.utc) - ts).total_seconds() / 86400.0)
    if age_days <= 30:
        return "fresh", 1.0
    if age_days <= 90:
        return "aging", 0.85
    if age_days <= 180:
        return "stale", 0.65
    return "expired", 0.45


def import_stix_bundle(db: Session, bundle_dict: dict[str, Any], source_name: str = "STIX 2.1 Bundle") -> dict[str, Any]:
    stix_validated = False
    if STIX2_AVAILABLE and stix2 is not None:
        try:
            stix2.parse(bundle_dict, allow_custom=True)
            stix_validated = True
        except Exception:
            stix_validated = False

    objects = bundle_dict.get("objects") or []
    imported = 0
    skipped = 0

    for obj in objects:
        if obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        matched_any = False
        for ind_type, regex in STIX_PATTERN_PATTERNS:
            for m in regex.finditer(pattern):
                val = m.group(1).strip().lower()
                existing = (
                    db.query(ThreatIndicator)
                    .filter(ThreatIndicator.indicator_type == ind_type, ThreatIndicator.value == val)
                    .first()
                )
                if existing:
                    existing.confidence = int(obj.get("confidence", existing.confidence))
                    existing.last_updated = datetime.now(timezone.utc)
                    skipped += 1
                    matched_any = True
                    continue

                ext_refs = obj.get("external_references") or []
                ref_url = ext_refs[0].get("url") if ext_refs and isinstance(ext_refs[0], dict) else None
                mitre_ids = [
                    ref.get("external_id")
                    for ref in ext_refs
                    if isinstance(ref, dict) and str(ref.get("external_id", "")).upper().startswith("T")
                ]
                labels = obj.get("indicator_types") or obj.get("labels") or ["suspicious"]
                threat_type = str(labels[0]) if labels else "suspicious"
                confidence = int(obj.get("confidence", 70))
                severity = "high" if confidence >= 80 else ("medium" if confidence >= 55 else "low")

                ind = ThreatIndicator(
                    indicator_type=ind_type,
                    value=val,
                    threat_type=threat_type,
                    source_name=source_name,
                    source_reference=ref_url,
                    confidence=confidence,
                    severity=severity,
                    description=str(obj.get("description") or obj.get("name") or ""),
                    mitre_techniques=mitre_ids,
                    stix_id=obj.get("id"),
                    first_seen=datetime.now(timezone.utc),
                    last_updated=datetime.now(timezone.utc),
                    is_active=True,
                )
                db.add(ind)
                imported += 1
                matched_any = True
        if not matched_any:
            skipped += 1

    db.commit()
    return {
        "stix_validated": stix_validated,
        "imported": imported,
        "skipped_or_updated": skipped,
    }


def enrich_events_with_threat_intel(db: Session, events: list[SecurityEvent]) -> dict[str, Any]:
    indicators = db.query(ThreatIndicator).filter(ThreatIndicator.is_active == True).all()  # noqa: E712
    index: dict[tuple[str, str], list[ThreatIndicator]] = {}
    for ind in indicators:
        index.setdefault((ind.indicator_type.lower(), ind.value.lower()), []).append(ind)

    total_matches = 0
    enriched_events = 0

    for ev in events:
        candidates: list[tuple[str, str, str]] = []
        if ev.src_ip:
            candidates.append(("ip", ev.src_ip.lower(), "src_ip"))
        if ev.dst_ip:
            candidates.append(("ip", ev.dst_ip.lower(), "dst_ip"))
        if ev.domain:
            candidates.append(("domain", ev.domain.lower(), "domain"))
        if ev.url:
            candidates.append(("url", ev.url.lower(), "url"))
        if ev.file_hash:
            h = ev.file_hash.lower()
            htype = "sha256" if len(h) == 64 else "md5"
            candidates.append((htype, h, "file_hash"))

        matches = []
        for itype, val, field_name in candidates:
            for ind in index.get((itype, val), []):
                freshness_tier, decay = compute_freshness(ind.last_updated)
                effective_conf = round(ind.confidence * decay, 1)
                matches.append(
                    {
                        "indicator_id": ind.id,
                        "indicator_type": ind.indicator_type,
                        "value": ind.value,
                        "matched_field": field_name,
                        "threat_type": ind.threat_type,
                        "source_name": ind.source_name,
                        "confidence": ind.confidence,
                        "effective_confidence": effective_conf,
                        "freshness": freshness_tier,
                        "severity": ind.severity,
                        "uncertainty_note": (
                            f"Matched {ind.source_name} (confidence {ind.confidence}%, freshness: {freshness_tier}). "
                            "Threat intelligence matches indicate investigative priority, not definitive proof of compromise; "
                            "corroborate with host/process context before containment."
                        ),
                    }
                )
        if matches:
            ev.enrichment_matches = matches
            enriched_events += 1
            total_matches += len(matches)

    db.commit()
    return {"enriched_events": enriched_events, "total_matches": total_matches}
