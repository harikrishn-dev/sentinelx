from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any

from app.detection.sigma_compat import DetectionRule


def _event_to_dict(event: Any) -> dict[str, Any]:
    if isinstance(event, dict):
        return event
    return {
        "id": getattr(event, "id", None),
        "event_uid": getattr(event, "event_uid", None),
        "timestamp": getattr(event, "timestamp", None),
        "source_type": getattr(event, "source_type", None),
        "event_category": getattr(event, "event_category", None),
        "event_action": getattr(event, "event_action", None),
        "outcome": getattr(event, "outcome", None),
        "severity": getattr(event, "severity", None),
        "host_name": getattr(event, "host_name", None),
        "user_name": getattr(event, "user_name", None),
        "src_ip": getattr(event, "src_ip", None),
        "src_port": getattr(event, "src_port", None),
        "dst_ip": getattr(event, "dst_ip", None),
        "dst_port": getattr(event, "dst_port", None),
        "protocol": getattr(event, "protocol", None),
        "process_name": getattr(event, "process_name", None),
        "parent_process_name": getattr(event, "parent_process_name", None),
        "command_line": getattr(event, "command_line", None),
        "domain": getattr(event, "domain", None),
        "url": getattr(event, "url", None),
        "file_hash": getattr(event, "file_hash", None),
        "file_path": getattr(event, "file_path", None),
        "bytes_sent": getattr(event, "bytes_sent", None),
        "bytes_received": getattr(event, "bytes_received", None),
        "event_code": getattr(event, "event_code", None),
        "enrichment_matches": getattr(event, "enrichment_matches", []) or [],
    }


def _match_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if actual is None:
        return False
    if "gt" in modifiers:
        try:
            return float(actual) > float(expected)
        except (TypeError, ValueError):
            return False
    if "gte" in modifiers:
        try:
            return float(actual) >= float(expected)
        except (TypeError, ValueError):
            return False
    if "lt" in modifiers:
        try:
            return float(actual) < float(expected)
        except (TypeError, ValueError):
            return False
    if "lte" in modifiers:
        try:
            return float(actual) <= float(expected)
        except (TypeError, ValueError):
            return False

    actual_str = str(actual).lower()
    exp_str = str(expected).lower()

    if "re" in modifiers:
        return re.search(str(expected), str(actual), re.IGNORECASE) is not None
    if "contains" in modifiers:
        return exp_str in actual_str
    if "startswith" in modifiers:
        return actual_str.startswith(exp_str)
    if "endswith" in modifiers:
        return actual_str.endswith(exp_str)
    return actual_str == exp_str


def _match_selection(event: dict[str, Any], selection: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for raw_key, expected in selection.items():
        parts = raw_key.split("|")
        field_name = parts[0]
        modifiers = parts[1:]
        actual = event.get(field_name)

        if isinstance(expected, list):
            if "all" in modifiers:
                ok = all(_match_value(actual, item, modifiers) for item in expected)
            else:
                ok = any(_match_value(actual, item, modifiers) for item in expected)
        else:
            ok = _match_value(actual, expected, modifiers)

        if not ok:
            return False, []
        reasons.append(f"{raw_key}={actual!r}")
    return True, reasons


def _eval_condition(condition: str, results: dict[str, bool]) -> bool:
    cond = condition.strip()
    if cond in results:
        return results[cond]
    if m := re.fullmatch(r"1 of (\w+)\*", cond):
        prefix = m.group(1)
        matched = [v for k, v in results.items() if k.startswith(prefix)]
        return any(matched)
    if m := re.fullmatch(r"all of (\w+)\*", cond):
        prefix = m.group(1)
        matched = [v for k, v in results.items() if k.startswith(prefix)]
        return bool(matched) and all(matched)

    tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[\w*]+", cond)
    expr_parts: list[str] = []
    for tok in tokens:
        if tok in {"(", ")", "and", "or", "not"}:
            expr_parts.append(tok)
        elif tok in results:
            expr_parts.append("True" if results[tok] else "False")
        else:
            expr_parts.append("False")
    try:
        return bool(eval(" ".join(expr_parts), {"__builtins__": {}}, {}))
    except Exception:
        return False


def match_rule_on_event(rule: DetectionRule, event: dict[str, Any]) -> tuple[bool, list[str]]:
    ls = rule.logsource or {}
    if ls.get("product") and event.get("source_type") and ls["product"] != event["source_type"]:
        return False, []
    if ls.get("category") and event.get("event_category") and ls["category"] != event["event_category"]:
        return False, []

    detection = rule.detection or {}
    condition = str(detection.get("condition") or "selection")
    sel_results: dict[str, bool] = {}
    all_reasons: list[str] = []

    for key, block in detection.items():
        if key == "condition":
            continue
        if isinstance(block, dict):
            matched, reasons = _match_selection(event, block)
            sel_results[key] = matched
            if matched and not key.startswith("filter"):
                all_reasons.extend(reasons)
        elif isinstance(block, list):
            any_ok = False
            for sub in block:
                if isinstance(sub, dict):
                    matched, reasons = _match_selection(event, sub)
                    if matched:
                        any_ok = True
                        if not key.startswith("filter"):
                            all_reasons.extend(reasons)
                        break
            sel_results[key] = any_ok

    return _eval_condition(condition, sel_results), all_reasons


def _collect_entities(events: list[dict[str, Any]]) -> dict[str, list[str]]:
    entities: dict[str, set[str]] = {
        "hosts": set(),
        "users": set(),
        "src_ips": set(),
        "dst_ips": set(),
        "processes": set(),
        "domains": set(),
        "file_hashes": set(),
    }
    for ev in events:
        if ev.get("host_name"):
            entities["hosts"].add(str(ev["host_name"]))
        if ev.get("user_name"):
            entities["users"].add(str(ev["user_name"]))
        if ev.get("src_ip"):
            entities["src_ips"].add(str(ev["src_ip"]))
        if ev.get("dst_ip"):
            entities["dst_ips"].add(str(ev["dst_ip"]))
        if ev.get("process_name"):
            entities["processes"].add(str(ev["process_name"]))
        if ev.get("domain"):
            entities["domains"].add(str(ev["domain"]))
        if ev.get("file_hash"):
            entities["file_hashes"].add(str(ev["file_hash"]))
    return {k: sorted(v) for k, v in entities.items() if v}


def _to_dt(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str):
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    return datetime.now(timezone.utc)


def _make_alert_uid(rule_id: str, event_ids: list[Any], group_key: str = "") -> str:
    payload = f"{rule_id}:{group_key}:{sorted(str(x) for x in event_ids)}"
    return f"alt-{hashlib.sha256(payload.encode()).hexdigest()[:16]}"


def evaluate_rules(rules: list[DetectionRule], raw_events: list[Any]) -> list[dict[str, Any]]:
    events = [_event_to_dict(e) for e in raw_events]
    events.sort(key=lambda e: _to_dt(e.get("timestamp")))

    alerts: list[dict[str, Any]] = []
    fired_by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rule in rules:
        if rule.correlation:
            continue
        matched_pairs: list[tuple[dict[str, Any], list[str]]] = []
        for ev in events:
            ok, reasons = match_rule_on_event(rule, ev)
            if ok:
                matched_pairs.append((ev, reasons))

        if not matched_pairs:
            continue

        if rule.threshold:
            min_count = int(rule.threshold.get("count", 5))
            window_sec = int(rule.threshold.get("timeframe_seconds", 300))
            group_fields = list(rule.threshold.get("group_by") or ["src_ip"])
            grouped: dict[tuple, list[tuple[dict[str, Any], list[str]]]] = defaultdict(list)
            for ev, reasons in matched_pairs:
                key = tuple(ev.get(f) or "unknown" for f in group_fields)
                grouped[key].append((ev, reasons))

            for gkey, items in grouped.items():
                items.sort(key=lambda pair: _to_dt(pair[0].get("timestamp")))
                start_idx = 0
                emitted_until = None
                for end_idx in range(len(items)):
                    end_ts = _to_dt(items[end_idx][0].get("timestamp"))
                    while _to_dt(items[start_idx][0].get("timestamp")) < end_ts - timedelta(seconds=window_sec):
                        start_idx += 1
                    window_slice = items[start_idx : end_idx + 1]
                    if len(window_slice) >= min_count:
                        first_ts = _to_dt(window_slice[0][0].get("timestamp"))
                        if emitted_until and first_ts <= emitted_until:
                            continue
                        ev_list = [p[0] for p in window_slice]
                        ev_ids = [e.get("id") or e.get("event_uid") for e in ev_list]
                        key_desc = ", ".join(f"{f}={v}" for f, v in zip(group_fields, gkey))
                        alert = {
                            "alert_uid": _make_alert_uid(rule.id, ev_ids, key_desc),
                            "rule_id": rule.id,
                            "rule_title": rule.title,
                            "severity": rule.level,
                            "confidence": 0.88,
                            "description": rule.description,
                            "explanation": (
                                f"Threshold triggered: {len(ev_list)} matching events within {window_sec}s "
                                f"(threshold >= {min_count}) grouped by {key_desc}. Sample match: {'; '.join(window_slice[0][1][:4])}."
                            ),
                            "detection_type": "threshold",
                            "mitre_tactics": rule.mitre_tactics,
                            "mitre_techniques": rule.mitre_techniques,
                            "matched_event_ids": ev_ids,
                            "entities": _collect_entities(ev_list),
                            "false_positive_notes": "; ".join(rule.falsepositives) if rule.falsepositives else None,
                            "first_seen": first_ts,
                            "last_seen": end_ts,
                        }
                        alerts.append(alert)
                        fired_by_rule[rule.id].append(alert)
                        emitted_until = end_ts
        else:
            grouped_single: dict[tuple, list[tuple[dict[str, Any], list[str]]]] = defaultdict(list)
            for ev, reasons in matched_pairs:
                gkey = (ev.get("host_name") or "", ev.get("src_ip") or "", ev.get("process_name") or ev.get("domain") or "")
                grouped_single[gkey].append((ev, reasons))

            for gkey, items in grouped_single.items():
                ev_list = [p[0] for p in items]
                ev_ids = [e.get("id") or e.get("event_uid") for e in ev_list]
                first_ts = _to_dt(ev_list[0].get("timestamp"))
                last_ts = _to_dt(ev_list[-1].get("timestamp"))
                sample_reasons = "; ".join(items[0][1][:5])
                alert = {
                    "alert_uid": _make_alert_uid(rule.id, ev_ids, str(gkey)),
                    "rule_id": rule.id,
                    "rule_title": rule.title,
                    "severity": rule.level,
                    "confidence": 0.85,
                    "description": rule.description,
                    "explanation": f"Rule '{rule.title}' matched {len(ev_list)} event(s) on criteria: {sample_reasons}.",
                    "detection_type": "rule",
                    "mitre_tactics": rule.mitre_tactics,
                    "mitre_techniques": rule.mitre_techniques,
                    "matched_event_ids": ev_ids,
                    "entities": _collect_entities(ev_list),
                    "false_positive_notes": "; ".join(rule.falsepositives) if rule.falsepositives else None,
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                }
                alerts.append(alert)
                fired_by_rule[rule.id].append(alert)

    for rule in rules:
        if not rule.correlation:
            continue
        req_rules = list(rule.correlation.get("rules") or [])
        min_distinct = int(rule.correlation.get("min_distinct_rules", len(req_rules)))
        window_sec = int(rule.correlation.get("timeframe_seconds", 1800))
        join_fields = list(rule.correlation.get("join_on") or ["hosts", "users", "src_ips"])

        candidate_alerts = []
        for rid in req_rules:
            candidate_alerts.extend(fired_by_rule.get(rid, []))
        if len({a["rule_id"] for a in candidate_alerts}) < min_distinct:
            continue

        candidate_alerts.sort(key=lambda a: a["first_seen"])
        used_clusters: set[str] = set()
        for idx, anchor in enumerate(candidate_alerts):
            anchor_entities: set[str] = set()
            for jf in join_fields:
                anchor_entities.update(anchor["entities"].get(jf, []))
            cluster = [anchor]
            for other in candidate_alerts[idx + 1 :]:
                if (other["first_seen"] - anchor["first_seen"]).total_seconds() > window_sec:
                    continue
                other_entities: set[str] = set()
                for jf in join_fields:
                    other_entities.update(other["entities"].get(jf, []))
                if anchor_entities & other_entities or (not anchor_entities and not other_entities):
                    cluster.append(other)
            distinct_rules = sorted({a["rule_id"] for a in cluster})
            if len(distinct_rules) >= min_distinct:
                sig = "|".join(distinct_rules) + "|" + ",".join(sorted(anchor_entities))
                if sig in used_clusters:
                    continue
                used_clusters.add(sig)
                merged_event_ids = sorted({eid for a in cluster for eid in a["matched_event_ids"]}, key=str)
                merged_entities: dict[str, set[str]] = defaultdict(set)
                for a in cluster:
                    for ek, evs in a["entities"].items():
                        merged_entities[ek].update(evs)
                merged_techniques = sorted(set(rule.mitre_techniques) | {t for a in cluster for t in a["mitre_techniques"]})
                merged_tactics = sorted(set(rule.mitre_tactics) | {t for a in cluster for t in a["mitre_tactics"]})
                alert = {
                    "alert_uid": _make_alert_uid(rule.id, merged_event_ids, sig),
                    "rule_id": rule.id,
                    "rule_title": rule.title,
                    "severity": rule.level,
                    "confidence": 0.94,
                    "description": rule.description,
                    "explanation": (
                        f"Multi-stage correlation detected {len(distinct_rules)} distinct indicators "
                        f"({', '.join(distinct_rules)}) within {window_sec}s linked via shared entities "
                        f"({', '.join(sorted(anchor_entities)[:5]) or 'temporal proximity'})."
                    ),
                    "detection_type": "correlation",
                    "mitre_tactics": merged_tactics,
                    "mitre_techniques": merged_techniques,
                    "matched_event_ids": merged_event_ids,
                    "entities": {k: sorted(v) for k, v in merged_entities.items()},
                    "false_positive_notes": "; ".join(rule.falsepositives) if rule.falsepositives else None,
                    "first_seen": min(a["first_seen"] for a in cluster),
                    "last_seen": max(a["last_seen"] for a in cluster),
                }
                alerts.append(alert)

    return alerts
