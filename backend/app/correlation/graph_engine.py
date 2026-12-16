from collections import defaultdict
from datetime import datetime
from typing import Any
import networkx as nx

from app.models.db_models import DetectionAlert, InvestigationCase, SecurityEvent


NODE_COLORS = {
    "ip": "#38bdf8",
    "host": "#818cf8",
    "user": "#34d399",
    "process": "#fbbf24",
    "domain": "#c084fc",
    "file_hash": "#fb7185",
    "alert": "#f87171",
    "case": "#f472b6",
}


def _node_id(node_type: str, value: str) -> str:
    return f"{node_type}:{value}"


def build_attack_graph(
    events: list[SecurityEvent],
    alerts: list[DetectionAlert],
    cases: list[InvestigationCase],
    only_alert_linked: bool = True,
    case_id: int | None = None,
) -> dict[str, Any]:
    G = nx.MultiDiGraph()
    node_event_ids: dict[str, set[int]] = defaultdict(set)
    node_alert_ids: dict[str, set[int]] = defaultdict(set)
    edge_evidence: dict[tuple[str, str, str], dict[str, Any]] = {}

    if case_id is not None:
        cases = [c for c in cases if c.id == case_id]
        alerts = [a for a in alerts if a.case_id == case_id]

    alert_event_id_set: set[int] = set()
    for a in alerts:
        for eid in a.matched_event_ids or []:
            if isinstance(eid, int):
                alert_event_id_set.add(eid)

    relevant_events = [e for e in events if (not only_alert_linked or e.id in alert_event_id_set)]
    if not relevant_events and events and not only_alert_linked:
        relevant_events = events[:150]

    def ensure_node(ntype: str, label: str, meta: dict[str, Any] | None = None) -> str:
        nid = _node_id(ntype, label)
        if not G.has_node(nid):
            G.add_node(
                nid,
                id=nid,
                node_type=ntype,
                label=label[:42] + ("..." if len(label) > 42 else ""),
                full_value=label,
                color=NODE_COLORS.get(ntype, "#94a3b8"),
                meta=meta or {},
            )
        return nid

    def add_evidence_edge(src: str, dst: str, relation: str, event_id: int | None, ts: datetime | None, reason: str) -> None:
        key = (src, dst, relation)
        if key not in edge_evidence:
            edge_evidence[key] = {
                "source": src,
                "target": dst,
                "relation": relation,
                "count": 0,
                "event_ids": set(),
                "first_seen": ts,
                "last_seen": ts,
                "explanation": reason,
            }
        rec = edge_evidence[key]
        rec["count"] += 1
        if event_id is not None:
            rec["event_ids"].add(event_id)
        if ts:
            ts_cmp = ts.replace(tzinfo=None)
            if rec["first_seen"] is None or ts_cmp < rec["first_seen"].replace(tzinfo=None):
                rec["first_seen"] = ts
            if rec["last_seen"] is None or ts_cmp > rec["last_seen"].replace(tzinfo=None):
                rec["last_seen"] = ts

    for ev in relevant_events:
        host_nid = ensure_node("host", ev.host_name) if ev.host_name else None
        user_nid = ensure_node("user", ev.user_name) if ev.user_name else None
        src_ip_nid = ensure_node("ip", ev.src_ip) if ev.src_ip else None
        dst_ip_nid = ensure_node("ip", ev.dst_ip) if ev.dst_ip else None
        proc_nid = ensure_node("process", ev.process_name) if ev.process_name else None
        domain_nid = ensure_node("domain", ev.domain) if ev.domain else None
        hash_nid = ensure_node("file_hash", ev.file_hash) if ev.file_hash else None

        for nid in (host_nid, user_nid, src_ip_nid, dst_ip_nid, proc_nid, domain_nid, hash_nid):
            if nid:
                node_event_ids[nid].add(ev.id)

        if src_ip_nid and host_nid:
            rel = "authenticated_to" if ev.event_category == "authentication" else "communicated_with"
            add_evidence_edge(src_ip_nid, host_nid, rel, ev.id, ev.timestamp, f"{ev.source_type}: {ev.event_action} ({ev.outcome})")
        if user_nid and host_nid:
            add_evidence_edge(user_nid, host_nid, "active_on", ev.id, ev.timestamp, f"User activity on {ev.host_name} ({ev.event_action})")
        if src_ip_nid and user_nid:
            add_evidence_edge(src_ip_nid, user_nid, "targeted_user", ev.id, ev.timestamp, f"Source IP {ev.src_ip} targeted account {ev.user_name}")
        if user_nid and proc_nid:
            add_evidence_edge(user_nid, proc_nid, "executed", ev.id, ev.timestamp, f"Executed process {ev.process_name}")
        elif host_nid and proc_nid:
            add_evidence_edge(host_nid, proc_nid, "ran_process", ev.id, ev.timestamp, f"Process {ev.process_name} observed on {ev.host_name}")
        if proc_nid and dst_ip_nid:
            add_evidence_edge(proc_nid, dst_ip_nid, "connected_to", ev.id, ev.timestamp, f"Process {ev.process_name} connected to {ev.dst_ip}:{ev.dst_port or '?'}")
        elif src_ip_nid and dst_ip_nid and src_ip_nid != dst_ip_nid:
            add_evidence_edge(src_ip_nid, dst_ip_nid, "network_flow", ev.id, ev.timestamp, f"{ev.protocol or 'ip'} flow to {ev.dst_ip}:{ev.dst_port or '?'}")
        if (proc_nid or src_ip_nid or host_nid) and domain_nid:
            origin = proc_nid or src_ip_nid or host_nid
            add_evidence_edge(origin, domain_nid, "queried_domain", ev.id, ev.timestamp, f"DNS/HTTP interaction with {ev.domain}")
        if domain_nid and dst_ip_nid:
            add_evidence_edge(domain_nid, dst_ip_nid, "resolved_to", ev.id, ev.timestamp, f"Domain {ev.domain} associated with {ev.dst_ip}")
        if (proc_nid or host_nid) and hash_nid:
            origin = proc_nid or host_nid
            add_evidence_edge(origin, hash_nid, "associated_hash", ev.id, ev.timestamp, f"Observed hash {ev.file_hash[:16]}...")

    for alert in alerts:
        alert_nid = ensure_node(
            "alert",
            f"[{alert.severity.upper()}] {alert.rule_title}",
            meta={
                "alert_id": alert.id,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "status": alert.status,
                "mitre_techniques": alert.mitre_techniques,
                "explanation": alert.explanation,
            },
        )
        node_alert_ids[alert_nid].add(alert.id)
        for eid in alert.matched_event_ids or []:
            if isinstance(eid, int):
                node_event_ids[alert_nid].add(eid)

        entities = alert.entities or {}
        mapping = [
            ("hosts", "host"),
            ("users", "user"),
            ("src_ips", "ip"),
            ("dst_ips", "ip"),
            ("processes", "process"),
            ("domains", "domain"),
            ("file_hashes", "file_hash"),
        ]
        for key, ntype in mapping:
            for val in entities.get(key, []):
                ent_nid = ensure_node(ntype, val)
                node_alert_ids[ent_nid].add(alert.id)
                add_evidence_edge(ent_nid, alert_nid, "triggered_alert", None, alert.first_seen, alert.explanation)

        if alert.case_id:
            matching_case = next((c for c in cases if c.id == alert.case_id), None)
            if matching_case:
                case_nid = ensure_node(
                    "case",
                    f"{matching_case.case_number}: {matching_case.title}",
                    meta={"case_id": matching_case.id, "status": matching_case.status, "severity": matching_case.severity},
                )
                add_evidence_edge(alert_nid, case_nid, "assigned_to_case", None, matching_case.created_at, f"Linked to investigation {matching_case.case_number}")

    for idx, ((src, dst, rel), rec) in enumerate(edge_evidence.items()):
        G.add_edge(
            src,
            dst,
            key=f"e-{idx}",
            relation=rel,
            count=rec["count"],
            event_ids=sorted(rec["event_ids"])[:50],
            first_seen=rec["first_seen"].isoformat() if rec["first_seen"] else None,
            last_seen=rec["last_seen"].isoformat() if rec["last_seen"] else None,
            explanation=rec["explanation"],
        )

    undirected = nx.Graph()
    undirected.add_nodes_from(G.nodes())
    for u, v in G.edges():
        undirected.add_edge(u, v)

    clusters = []
    node_to_cluster: dict[str, int] = {}
    for c_idx, comp in enumerate(sorted(nx.connected_components(undirected), key=len, reverse=True), start=1):
        comp_alerts = {aid for n in comp for aid in node_alert_ids.get(n, set())}
        comp_events = {eid for n in comp for eid in node_event_ids.get(n, set())}
        for n in comp:
            node_to_cluster[n] = c_idx
        clusters.append(
            {
                "cluster_id": c_idx,
                "node_count": len(comp),
                "alert_count": len(comp_alerts),
                "event_count": len(comp_events),
                "entities": sorted(n for n in comp if not n.startswith(("alert:", "case:")))[:12],
            }
        )

    cy_nodes = []
    for nid, data in G.nodes(data=True):
        cy_nodes.append(
            {
                "data": {
                    "id": nid,
                    "label": data["label"],
                    "full_value": data["full_value"],
                    "node_type": data["node_type"],
                    "color": data["color"],
                    "degree": G.degree(nid),
                    "cluster_id": node_to_cluster.get(nid, 0),
                    "event_count": len(node_event_ids.get(nid, set())),
                    "alert_count": len(node_alert_ids.get(nid, set())),
                    "event_ids": sorted(node_event_ids.get(nid, set()))[:50],
                    "alert_ids": sorted(node_alert_ids.get(nid, set()))[:30],
                    "meta": data.get("meta", {}),
                }
            }
        )

    cy_edges = []
    for idx, (u, v, data) in enumerate(G.edges(data=True)):
        cy_edges.append(
            {
                "data": {
                    "id": f"edge-{idx}",
                    "source": u,
                    "target": v,
                    "relation": data["relation"],
                    "label": f"{data['relation']} ({data['count']})" if data["count"] > 1 else data["relation"],
                    "count": data["count"],
                    "event_ids": data["event_ids"],
                    "first_seen": data["first_seen"],
                    "last_seen": data["last_seen"],
                    "explanation": data["explanation"],
                }
            }
        )

    timeline = []
    for ev in sorted(relevant_events, key=lambda e: e.timestamp)[:120]:
        timeline.append(
            {
                "type": "event",
                "id": ev.id,
                "timestamp": ev.timestamp.isoformat(),
                "source_type": ev.source_type,
                "action": ev.event_action,
                "summary": f"[{ev.source_type}] {ev.event_action} host={ev.host_name or '-'} user={ev.user_name or '-'} src={ev.src_ip or '-'} dst={ev.dst_ip or ev.domain or '-'}",
                "severity": ev.severity,
            }
        )
    for alert in sorted(alerts, key=lambda a: a.first_seen):
        timeline.append(
            {
                "type": "alert",
                "id": alert.id,
                "timestamp": alert.first_seen.isoformat(),
                "source_type": alert.detection_type,
                "action": alert.rule_id,
                "summary": f"ALERT [{alert.severity.upper()}]: {alert.rule_title}",
                "severity": alert.severity,
                "mitre_techniques": alert.mitre_techniques,
            }
        )
    timeline.sort(key=lambda item: item["timestamp"])

    return {
        "nodes": cy_nodes,
        "edges": cy_edges,
        "stats": {
            "total_nodes": len(cy_nodes),
            "total_edges": len(cy_edges),
            "cluster_count": len(clusters),
            "node_type_counts": dict(sorted(defaultdict(int, {
                t: sum(1 for n in cy_nodes if n["data"]["node_type"] == t)
                for t in NODE_COLORS
            }).items())),
        },
        "clusters": clusters,
        "timeline": timeline,
    }
