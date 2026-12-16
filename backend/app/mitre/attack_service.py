import json
from pathlib import Path
from typing import Any

from app.detection.sigma_compat import DetectionRule
from app.models.db_models import DetectionAlert


class MitreAttackService:
    """Official MITRE ATT&CK Enterprise metadata, coverage matrix, and Navigator v4.5 layer exporter."""

    def __init__(self, catalog_path: Path):
        self.catalog_path = catalog_path
        self._data = self._load_catalog()

    def _load_catalog(self) -> dict[str, Any]:
        if not self.catalog_path.exists():
            return {"version": "16.1", "tactics": [], "techniques": {}}
        return json.loads(self.catalog_path.read_text(encoding="utf-8"))

    def get_technique(self, tech_id: str) -> dict[str, Any] | None:
        return self._data.get("techniques", {}).get(tech_id.upper())

    def build_coverage_matrix(
        self,
        rules: list[DetectionRule],
        alerts: list[DetectionAlert],
    ) -> dict[str, Any]:
        techniques_meta: dict[str, Any] = self._data.get("techniques", {})
        tactics_order: list[dict[str, str]] = self._data.get("tactics", [])

        rules_by_tech: dict[str, list[dict[str, str]]] = {}
        for r in rules:
            for tid in r.mitre_techniques:
                rules_by_tech.setdefault(tid, []).append(
                    {"rule_id": r.id, "title": r.title, "level": r.level}
                )

        alerts_by_tech: dict[str, list[dict[str, Any]]] = {}
        for a in alerts:
            for tid in a.mitre_techniques or []:
                alerts_by_tech.setdefault(tid.upper(), []).append(
                    {"alert_id": a.id, "rule_title": a.rule_title, "severity": a.severity}
                )

        matrix = []
        for tactic in tactics_order:
            slug = tactic["shortname"]
            t_items = []
            for tid, meta in techniques_meta.items():
                if slug in meta.get("tactics", []):
                    r_list = rules_by_tech.get(tid, [])
                    a_list = alerts_by_tech.get(tid, [])
                    t_items.append(
                        {
                            "technique_id": tid,
                            "name": meta["name"],
                            "url": meta["url"],
                            "tactic": slug,
                            "rule_count": len(r_list),
                            "alert_count": len(a_list),
                            "rules": r_list,
                            "alerts": a_list,
                            "status": "detected" if a_list else ("covered" if r_list else "uncovered"),
                        }
                    )
            t_items.sort(key=lambda x: x["technique_id"])
            matrix.append(
                {
                    "tactic_id": tactic["id"],
                    "shortname": slug,
                    "name": tactic["name"],
                    "techniques": t_items,
                }
            )

        unique_covered = {tid for tid in rules_by_tech if tid in techniques_meta}
        unique_detected = {tid for tid in alerts_by_tech if tid in techniques_meta}
        total_tracked = len(techniques_meta)

        return {
            "attack_version": self._data.get("version", "16.1"),
            "domain": "enterprise-attack",
            "summary": {
                "tracked_techniques": total_tracked,
                "covered_by_rules": len(unique_covered),
                "detected_in_telemetry": len(unique_detected),
                "coverage_pct": round((len(unique_covered) / total_tracked) * 100, 1) if total_tracked else 0.0,
            },
            "matrix": matrix,
        }

    def export_navigator_layer(
        self,
        rules: list[DetectionRule],
        alerts: list[DetectionAlert],
        layer_name: str = "SentinelX Detection & Incident Coverage",
    ) -> dict[str, Any]:
        techniques_meta: dict[str, Any] = self._data.get("techniques", {})
        rule_counts: dict[str, list[str]] = {}
        alert_counts: dict[str, int] = {}

        for r in rules:
            for tid in r.mitre_techniques:
                rule_counts.setdefault(tid, []).append(r.title)
        for a in alerts:
            for tid in a.mitre_techniques or []:
                alert_counts[tid.upper()] = alert_counts.get(tid.upper(), 0) + 1

        layer_techniques = []
        for tid in sorted(set(rule_counts) | set(alert_counts)):
            meta = techniques_meta.get(tid, {})
            r_titles = rule_counts.get(tid, [])
            a_cnt = alert_counts.get(tid, 0)
            score = 100 if a_cnt > 0 else 50
            color = "#ef4444" if a_cnt > 0 else "#3b82f6"
            tactics = meta.get("tactics") or [None]
            for tac in tactics:
                entry: dict[str, Any] = {
                    "techniqueID": tid,
                    "score": score,
                    "color": color,
                    "comment": f"Rules ({len(r_titles)}): {', '.join(r_titles[:3])}; Active Alerts: {a_cnt}",
                    "enabled": True,
                    "showSubtechniques": "." in tid,
                }
                if tac:
                    entry["tactic"] = tac
                layer_techniques.append(entry)

        return {
            "name": layer_name,
            "versions": {
                "attack": self._data.get("version", "16.1"),
                "navigator": "4.9.5",
                "layer": "4.5",
            },
            "domain": "enterprise-attack",
            "description": "Generated by SentinelX Defensive Detection & Investigation Platform. Red = active alert detected; Blue = Sigma rule coverage.",
            "sorting": 3,
            "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True},
            "hideDisabled": False,
            "techniques": layer_techniques,
            "gradient": {
                "colors": ["#1e293b", "#3b82f6", "#ef4444"],
                "minValue": 0,
                "maxValue": 100,
            },
            "legendItems": [
                {"label": "Active Alert Detected", "color": "#ef4444"},
                {"label": "Covered by Detection Rule", "color": "#3b82f6"},
            ],
        }
