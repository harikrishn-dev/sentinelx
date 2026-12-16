import json
from typing import Any

from app.parsers.base import ParseResult
from app.parsers.linux_auth import parse_linux_auth
from app.parsers.suricata import parse_suricata
from app.parsers.sysmon import parse_sysmon
from app.parsers.zeek import parse_zeek

PARSERS = {
    "sysmon": parse_sysmon,
    "linux_auth": parse_linux_auth,
    "suricata": parse_suricata,
    "zeek": parse_zeek,
}


def detect_source_type(payload: str | list[dict[str, Any]]) -> str:
    if isinstance(payload, list) and payload:
        sample = payload[0]
        if isinstance(sample, dict):
            if "EventID" in sample or "UtcTime" in sample:
                return "sysmon"
            if "event_type" in sample:
                return "suricata"
            if "id.orig_h" in sample or ("ts" in sample and ("_path" in sample or "query" in sample)):
                return "zeek"
            if "raw" in sample:
                return "linux_auth"
    elif isinstance(payload, str):
        text = payload.strip()
        if text.startswith("<"):
            return "sysmon"
        first_line = text.splitlines()[0].strip() if text else ""
        if first_line.startswith("{") or first_line.startswith("["):
            try:
                obj = json.loads(first_line) if first_line.startswith("{") else json.loads(text)[0]
                if isinstance(obj, dict):
                    if "EventID" in obj or "UtcTime" in obj:
                        return "sysmon"
                    if "event_type" in obj:
                        return "suricata"
                    if "id.orig_h" in obj or "ts" in obj:
                        return "zeek"
            except Exception:
                pass
        return "linux_auth"
    raise ValueError("Unable to auto-detect telemetry source_type")


def parse_telemetry(
    source_type: str,
    payload: str | list[dict[str, Any]],
    scenario_tag: str | None = None,
    is_simulated: bool = True,
) -> tuple[str, ParseResult]:
    resolved = detect_source_type(payload) if source_type == "auto" else source_type.lower()
    if resolved not in PARSERS:
        raise ValueError(f"Unsupported source_type '{source_type}'. Supported: {sorted(PARSERS)}")
    return resolved, PARSERS[resolved](payload, scenario_tag=scenario_tag, is_simulated=is_simulated)
