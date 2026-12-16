import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import yaml

try:
    from sigma.rule import SigmaRule
    PYSIGMA_AVAILABLE = True
except Exception:
    SigmaRule = None
    PYSIGMA_AVAILABLE = False


SUPPORTED_SIGMA_CAPABILITIES = {
    "pysigma_installed": PYSIGMA_AVAILABLE,
    "supported_modifiers": [
        "exact (default case-insensitive string/numeric match)",
        "|contains",
        "|contains|all",
        "|startswith",
        "|endswith",
        "|re (regular expression)",
        "|gt / |gte / |lt / |lte (numeric comparisons)",
    ],
    "supported_conditions": [
        "selection",
        "selection and not filter",
        "selection1 or selection2",
        "selection1 and selection2",
        "1 of selection*",
        "all of selection*",
    ],
    "supported_extensions": [
        "threshold (count + group_by + timeframe_seconds)",
        "correlation (multi-stage distinct rule/action sequence within timeframe_seconds)",
        "embedded test_cases (positive & negative fixtures per rule)",
    ],
    "not_claimed": [
        "Universal Sigma backend transpilation (Splunk/KQL/EQL)",
        "Full Sigma near/temporal pipe aggregation syntax",
        "CIDR range expansion inside pySigma pipelines",
    ],
}


@dataclass
class DetectionRule:
    id: str
    title: str
    status: str
    level: str
    description: str
    author: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    threshold: dict[str, Any] | None = None
    correlation: dict[str, Any] | None = None
    test_cases: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    source_file: str = ""
    raw_yaml: str = ""
    pysigma_valid: bool = False
    pysigma_notes: str = ""

    @property
    def mitre_tactics(self) -> list[str]:
        tactics = []
        for tag in self.tags:
            if tag.startswith("attack.") and not tag.startswith("attack.t"):
                tactics.append(tag.replace("attack.", ""))
        return sorted(set(tactics))

    @property
    def mitre_techniques(self) -> list[str]:
        techniques = []
        for tag in self.tags:
            low = tag.lower()
            if low.startswith("attack.t"):
                techniques.append(tag.split(".", 1)[1].upper())
        return sorted(set(techniques))


def validate_with_pysigma(rule_dict: dict[str, Any]) -> tuple[bool, str]:
    if not PYSIGMA_AVAILABLE or SigmaRule is None:
        return False, "pySigma not installed"
    sigma_core = {
        k: v
        for k, v in rule_dict.items()
        if k in {"title", "id", "status", "description", "author", "date", "references", "tags", "logsource", "detection", "falsepositives", "level"}
    }
    if "id" in sigma_core:
        try:
            uuid.UUID(str(sigma_core["id"]))
        except ValueError:
            sigma_core["id"] = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sentinelx.rule.{sigma_core['id']}"))
    if "detection" not in sigma_core:
        return False, "Correlation-only rule without standard Sigma detection block"
    try:
        SigmaRule.from_dict(sigma_core)
        return True, "Validated with pySigma SigmaRule.from_dict()"
    except Exception as exc:
        return False, f"pySigma validation note: {exc}"


def parse_rule_yaml(raw_yaml: str, source_file: str = "<inline>") -> DetectionRule:
    data = yaml.safe_load(raw_yaml)
    if not isinstance(data, dict):
        raise ValueError(f"Rule YAML in {source_file} must be a mapping")
    required = ["id", "title", "level", "description"]
    for key in required:
        if key not in data:
            raise ValueError(f"Rule in {source_file} missing required field '{key}'")

    pysigma_valid, pysigma_notes = validate_with_pysigma(data)
    return DetectionRule(
        id=str(data["id"]),
        title=str(data["title"]),
        status=str(data.get("status", "stable")),
        level=str(data.get("level", "medium")).lower(),
        description=str(data["description"]).strip(),
        author=str(data.get("author", "SentinelX Detection Engineering")),
        logsource=data.get("logsource") or {},
        detection=data.get("detection") or {},
        tags=list(data.get("tags") or []),
        falsepositives=list(data.get("falsepositives") or []),
        threshold=data.get("threshold"),
        correlation=data.get("correlation"),
        test_cases=data.get("test_cases") or {},
        source_file=source_file,
        raw_yaml=raw_yaml,
        pysigma_valid=pysigma_valid,
        pysigma_notes=pysigma_notes,
    )


def load_rules_from_dir(rules_dir: Path) -> list[DetectionRule]:
    rules: list[DetectionRule] = []
    if not rules_dir.exists():
        return rules
    for path in sorted(rules_dir.glob("*.yml")) + sorted(rules_dir.glob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        rules.append(parse_rule_yaml(raw, source_file=path.name))
    return rules
