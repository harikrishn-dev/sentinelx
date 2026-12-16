import json
from typing import Any

from app.models.schemas import NormalizedEvent
from app.parsers.base import ParseResult, make_event_uid, parse_timestamp, safe_int

SURICATA_SEV_MAP = {1: "critical", 2: "high", 3: "medium", 4: "low"}


def parse_suricata(
    payload: str | list[dict[str, Any]],
    scenario_tag: str | None = None,
    is_simulated: bool = True,
) -> ParseResult:
    result = ParseResult()
    records: list[dict[str, Any]] = []

    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, str):
        text = payload.strip()
        if not text:
            return result
        try:
            loaded = json.loads(text)
            records = loaded if isinstance(loaded, list) else [loaded]
        except json.JSONDecodeError:
            for line_no, line in enumerate(text.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        records.append(obj)
                    else:
                        result.malformed_count += 1
                        result.errors.append(f"Line {line_no}: expected JSON object")
                except json.JSONDecodeError as exc:
                    result.malformed_count += 1
                    result.errors.append(f"Line {line_no}: {exc}")

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            result.malformed_count += 1
            result.errors.append(f"Record {idx}: not a JSON object")
            continue
        try:
            event_type = str(rec.get("event_type") or "").lower()
            if not event_type:
                raise ValueError("Missing Suricata event_type")
            ts = parse_timestamp(rec.get("timestamp"))
            alert = rec.get("alert") or {}
            dns = rec.get("dns") or {}
            http = rec.get("http") or {}
            tls = rec.get("tls") or {}
            flow = rec.get("flow") or {}

            category = "network"
            action = f"suricata_{event_type}"
            severity = "info"
            domain = dns.get("rrname") or http.get("hostname") or tls.get("sni")
            url = None
            if http.get("hostname") and http.get("url"):
                url = f"http://{http['hostname']}{http['url']}"
            command_line = None

            if event_type == "alert":
                category = "alert"
                action = "ids_alert"
                severity = SURICATA_SEV_MAP.get(safe_int(alert.get("severity")) or 3, "medium")
                command_line = alert.get("signature")
            elif event_type == "dns":
                category = "dns"
                action = "dns_query"
            elif event_type == "http":
                category = "network"
                action = "http_request"
                command_line = f"{http.get('http_method', 'GET')} {http.get('url', '/')}"
            elif event_type == "flow":
                category = "network"
                action = "network_flow"

            result.events.append(
                NormalizedEvent(
                    event_uid=make_event_uid("suricata", rec, idx),
                    timestamp=ts,
                    source_type="suricata",
                    event_category=category,
                    event_action=action,
                    outcome="success",
                    severity=severity,
                    host_name=rec.get("host") or rec.get("sensor") or "suricata-sensor-01",
                    src_ip=rec.get("src_ip"),
                    src_port=safe_int(rec.get("src_port")),
                    dst_ip=rec.get("dest_ip") or rec.get("dst_ip"),
                    dst_port=safe_int(rec.get("dest_port") or rec.get("dst_port")),
                    protocol=(rec.get("proto") or "").lower() or None,
                    domain=domain,
                    url=url,
                    command_line=command_line,
                    bytes_sent=safe_int(flow.get("bytes_toserver")),
                    bytes_received=safe_int(flow.get("bytes_toclient")),
                    event_code=str(alert.get("signature_id")) if alert.get("signature_id") else event_type,
                    scenario_tag=scenario_tag or rec.get("_scenario_tag"),
                    is_simulated=is_simulated,
                    ground_truth_label=rec.get("_ground_truth"),
                    raw_event=rec,
                )
            )
        except Exception as exc:
            result.malformed_count += 1
            result.errors.append(f"Suricata record {idx}: {exc}")

    return result
