import json
from typing import Any

from app.models.schemas import NormalizedEvent
from app.parsers.base import ParseResult, make_event_uid, parse_timestamp, safe_int


def parse_zeek(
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
            if "ts" not in rec:
                raise ValueError("Missing Zeek 'ts' field")
            ts = parse_timestamp(rec["ts"])
            log_type = str(rec.get("_path") or rec.get("log_type") or "").lower()
            if not log_type:
                if "query" in rec:
                    log_type = "dns"
                elif "uri" in rec and "host" in rec:
                    log_type = "http"
                elif "sha256" in rec or "md5" in rec:
                    log_type = "files"
                else:
                    log_type = "conn"

            category = "dns" if log_type == "dns" else ("file" if log_type == "files" else "network")
            action = f"zeek_{log_type}"
            domain = rec.get("query") or rec.get("host")
            url = f"http://{rec['host']}{rec['uri']}" if rec.get("host") and rec.get("uri") else None
            file_hash = (rec.get("sha256") or rec.get("md5") or "").lower() or None

            result.events.append(
                NormalizedEvent(
                    event_uid=make_event_uid("zeek", rec, idx),
                    timestamp=ts,
                    source_type="zeek",
                    event_category=category,
                    event_action=action,
                    outcome="failure" if rec.get("rcode_name") == "NXDOMAIN" else "success",
                    severity="info",
                    host_name=rec.get("sensor") or "zeek-sensor-01",
                    src_ip=rec.get("id.orig_h") or rec.get("src_ip"),
                    src_port=safe_int(rec.get("id.orig_p") or rec.get("src_port")),
                    dst_ip=rec.get("id.resp_h") or rec.get("dst_ip"),
                    dst_port=safe_int(rec.get("id.resp_p") or rec.get("dst_port")),
                    protocol=(rec.get("proto") or "").lower() or None,
                    domain=domain,
                    url=url,
                    file_hash=file_hash,
                    bytes_sent=safe_int(rec.get("orig_bytes")),
                    bytes_received=safe_int(rec.get("resp_bytes")),
                    event_code=rec.get("conn_state") or rec.get("rcode_name") or log_type,
                    scenario_tag=scenario_tag or rec.get("_scenario_tag"),
                    is_simulated=is_simulated,
                    ground_truth_label=rec.get("_ground_truth"),
                    raw_event=rec,
                )
            )
        except Exception as exc:
            result.malformed_count += 1
            result.errors.append(f"Zeek record {idx}: {exc}")

    return result
