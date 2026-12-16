from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sqlalchemy.orm import Session

from app.models.db_models import DetectionAlert, MLAnomalyRecord, SecurityEvent

FEATURE_NAMES = [
    "event_count",
    "failed_auth_count",
    "failed_auth_ratio",
    "unique_users_targeted",
    "unique_dst_ips",
    "unique_domains",
    "nxdomain_ratio",
    "total_bytes_sent_kb",
    "bytes_out_in_ratio",
    "rare_port_ratio",
    "off_hours_ratio",
]

COMMON_PORTS = {22, 53, 80, 123, 443, 445, 3389, 5432, 8080}


def _floor_window(ts: datetime, minutes: int = 15) -> datetime:
    t = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    floored_min = (t.minute // minutes) * minutes
    return t.replace(minute=floored_min, second=0, microsecond=0)


def extract_behavioral_windows(
    events: list[SecurityEvent],
    window_minutes: int = 15,
) -> list[dict[str, Any]]:
    buckets: dict[tuple[str, datetime], list[SecurityEvent]] = defaultdict(list)

    for ev in events:
        entity = ev.src_ip or ev.host_name
        if not entity:
            continue
        w_start = _floor_window(ev.timestamp, window_minutes)
        buckets[(entity, w_start)].append(ev)

    rows: list[dict[str, Any]] = []
    for (entity, w_start), evs in sorted(buckets.items(), key=lambda x: x[0][1]):
        total = len(evs)
        auth_evs = [e for e in evs if e.event_category == "authentication"]
        failed_auth = [e for e in auth_evs if e.outcome == "failure"]
        dns_evs = [e for e in evs if e.event_category == "dns"]
        nxdomain = [e for e in dns_evs if e.outcome == "failure" or (e.event_code or "").upper() == "NXDOMAIN"]
        net_evs = [e for e in evs if e.dst_port is not None]
        rare_ports = [e for e in net_evs if e.dst_port not in COMMON_PORTS]
        off_hours = [e for e in evs if (e.timestamp.hour < 6 or e.timestamp.hour >= 22)]

        bytes_sent = sum(e.bytes_sent or 0 for e in evs)
        bytes_recv = sum(e.bytes_received or 0 for e in evs)

        features = {
            "event_count": float(total),
            "failed_auth_count": float(len(failed_auth)),
            "failed_auth_ratio": round(len(failed_auth) / len(auth_evs), 4) if auth_evs else 0.0,
            "unique_users_targeted": float(len({e.user_name for e in evs if e.user_name})),
            "unique_dst_ips": float(len({e.dst_ip for e in evs if e.dst_ip})),
            "unique_domains": float(len({e.domain for e in evs if e.domain})),
            "nxdomain_ratio": round(len(nxdomain) / len(dns_evs), 4) if dns_evs else 0.0,
            "total_bytes_sent_kb": round(bytes_sent / 1024.0, 2),
            "bytes_out_in_ratio": round(bytes_sent / max(bytes_recv, 1024), 4) if bytes_sent > 0 else 0.0,
            "rare_port_ratio": round(len(rare_ports) / len(net_evs), 4) if net_evs else 0.0,
            "off_hours_ratio": round(len(off_hours) / total, 4) if total else 0.0,
        }

        gt_labels = [e.ground_truth_label for e in evs if e.ground_truth_label in {"malicious", "benign"}]
        gt_anomalous = ("malicious" in gt_labels) if gt_labels else None

        rows.append(
            {
                "entity_type": "src_ip_or_host_window",
                "entity_key": entity,
                "window_start": w_start,
                "window_end": w_start + timedelta(minutes=window_minutes),
                "features": features,
                "related_event_ids": [e.id for e in evs],
                "ground_truth_anomalous": gt_anomalous,
            }
        )
    return rows


def run_ml_anomaly_detection(
    db: Session,
    contamination: float = 0.05,
    window_minutes: int = 15,
    random_state: int = 42,
) -> dict[str, Any]:
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()
    alerts = db.query(DetectionAlert).all()
    windows = extract_behavioral_windows(events, window_minutes=window_minutes)

    if len(windows) < 6:
        return {
            "status": "insufficient_data",
            "message": f"Need at least 6 behavioral time windows for unsupervised ML scoring; found {len(windows)}.",
            "windows_scored": len(windows),
        }

    X = np.array([[w["features"][f] for f in FEATURE_NAMES] for w in windows], dtype=float)
    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X)

    clf = IsolationForest(
        n_estimators=150,
        contamination=min(max(contamination, 0.02), 0.35),
        random_state=random_state,
        n_jobs=1,
    )
    clf.fit(X_scaled)
    raw_if = -clf.decision_function(X_scaled)
    if_min, if_max = float(raw_if.min()), float(raw_if.max())
    if_norm = (raw_if - if_min) / (if_max - if_min + 1e-9)

    medians = np.median(X, axis=0)
    mad = np.median(np.abs(X - medians), axis=0)
    stds = np.std(X, axis=0)
    scale = np.where(mad > 1e-6, 1.4826 * mad, np.where(stds > 1e-6, stds, 1.0))
    robust_z_matrix = np.abs((X - medians) / scale)
    top3_z = np.mean(np.sort(robust_z_matrix, axis=1)[:, -3:], axis=1)
    z_norm = np.clip(top3_z / 5.0, 0.0, 1.0)

    combined = 0.65 * if_norm + 0.35 * z_norm
    threshold = float(np.quantile(combined, 1.0 - min(max(contamination, 0.05), 0.3)))

    rule_alert_event_ids: set[int] = set()
    for a in alerts:
        for eid in a.matched_event_ids or []:
            if isinstance(eid, int):
                rule_alert_event_ids.add(eid)

    db.query(MLAnomalyRecord).delete()
    records: list[MLAnomalyRecord] = []

    for idx, w in enumerate(windows):
        z_row = robust_z_matrix[idx]
        z_sum = float(np.sum(z_row)) + 1e-9
        contribs = []
        for f_idx, fname in enumerate(FEATURE_NAMES):
            if z_row[f_idx] > 0.5:
                contribs.append(
                    {
                        "feature": fname,
                        "value": w["features"][fname],
                        "baseline_median": round(float(medians[f_idx]), 3),
                        "robust_z": round(float(z_row[f_idx]), 2),
                        "contribution_pct": round(float(z_row[f_idx] / z_sum) * 100, 1),
                    }
                )
        contribs.sort(key=lambda c: c["robust_z"], reverse=True)

        matched_by_rules = bool(set(w["related_event_ids"]) & rule_alert_event_ids)
        is_anom = bool(combined[idx] >= threshold and top3_z[idx] >= 1.5)

        rec = MLAnomalyRecord(
            entity_type=w["entity_type"],
            entity_key=w["entity_key"],
            window_start=w["window_start"],
            window_end=w["window_end"],
            isolation_forest_score=round(float(if_norm[idx]), 4),
            robust_z_score=round(float(top3_z[idx]), 4),
            combined_anomaly_score=round(float(combined[idx]), 4),
            is_anomalous=is_anom,
            features=w["features"],
            feature_contributions=contribs[:5],
            related_event_ids=w["related_event_ids"],
            matched_by_rules=matched_by_rules,
            ground_truth_anomalous=w["ground_truth_anomalous"],
        )
        db.add(rec)
        records.append(rec)

    db.commit()

    metrics = compute_ml_vs_rule_metrics(records)
    return {
        "status": "completed",
        "model": "IsolationForest (n_estimators=150) + Robust Z-Score (Median/MAD)",
        "windows_scored": len(records),
        "anomalies_flagged": sum(1 for r in records if r.is_anomalous),
        "score_threshold": round(threshold, 4),
        "comparison": metrics,
    }


def compute_ml_vs_rule_metrics(records: list[MLAnomalyRecord]) -> dict[str, Any]:
    labelled = [r for r in records if r.ground_truth_anomalous is not None]

    def _prf(preds: list[bool], actuals: list[bool]) -> dict[str, Any]:
        tp = sum(1 for p, a in zip(preds, actuals) if p and a)
        fp = sum(1 for p, a in zip(preds, actuals) if p and not a)
        tn = sum(1 for p, a in zip(preds, actuals) if not p and not a)
        fn = sum(1 for p, a in zip(preds, actuals) if not p and a)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        return {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
        }

    if not labelled:
        return {"labelled_windows": 0, "note": "No ground-truth labels present in current telemetry."}

    actuals = [bool(r.ground_truth_anomalous) for r in labelled]
    ml_preds = [bool(r.is_anomalous) for r in labelled]
    rule_preds = [bool(r.matched_by_rules) for r in labelled]
    hybrid_preds = [m or ru for m, ru in zip(ml_preds, rule_preds)]

    ml_only = sum(1 for r in labelled if r.is_anomalous and not r.matched_by_rules and r.ground_truth_anomalous)
    rule_only = sum(1 for r in labelled if r.matched_by_rules and not r.is_anomalous and r.ground_truth_anomalous)
    both = sum(1 for r in labelled if r.is_anomalous and r.matched_by_rules and r.ground_truth_anomalous)

    return {
        "labelled_windows": len(labelled),
        "positive_windows": sum(actuals),
        "ml_anomaly_detector": _prf(ml_preds, actuals),
        "rule_based_engine": _prf(rule_preds, actuals),
        "hybrid_union": _prf(hybrid_preds, actuals),
        "true_positive_overlap": {
            "detected_by_both": both,
            "detected_by_ml_only": ml_only,
            "detected_by_rules_only": rule_only,
        },
        "limitation_note": (
            "Unsupervised behavioral anomaly detection complements deterministic Sigma rules by catching "
            "low-and-slow volumetric or off-hours deviations (e.g., unusual egress ratios) without signatures, "
            "but exhibits higher false-positive sensitivity on small window populations."
        ),
    }
