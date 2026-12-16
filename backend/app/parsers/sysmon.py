import json
import xml.etree.ElementTree as ET
from typing import Any

from app.models.schemas import NormalizedEvent
from app.parsers.base import ParseResult, extract_hash, make_event_uid, parse_timestamp, safe_int

SYSMON_EVENT_MAP = {
    "1": ("process", "process_creation"),
    "3": ("network", "network_connection"),
    "7": ("file", "image_loaded"),
    "10": ("process", "process_access"),
    "11": ("file", "file_created"),
    "13": ("file", "registry_value_set"),
    "22": ("dns", "dns_query"),
}


def _parse_xml_events(xml_text: str) -> list[dict[str, Any]]:
    stripped = xml_text.strip()
    if not stripped.startswith("<"):
        return []
    wrapped = f"<Events>{stripped}</Events>" if not stripped.startswith("<Events") else stripped
    root = ET.fromstring(wrapped)
    records: list[dict[str, Any]] = []
    for event_el in root.iter():
        if not event_el.tag.endswith("Event"):
            continue
        rec: dict[str, Any] = {}
        for child in event_el:
            tag = child.tag.split("}")[-1]
            if tag == "System":
                for sc in child:
                    stag = sc.tag.split("}")[-1]
                    if stag == "EventID":
                        rec["EventID"] = sc.text
                    elif stag == "Computer":
                        rec["Computer"] = sc.text
                    elif stag == "TimeCreated":
                        rec["UtcTime"] = sc.attrib.get("SystemTime")
            elif tag == "EventData":
                for dc in child:
                    name = dc.attrib.get("Name")
                    if name:
                        rec[name] = dc.text
        if rec:
            records.append(rec)
    return records


def parse_sysmon(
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
        if text.startswith("<"):
            try:
                records = _parse_xml_events(text)
            except ET.ParseError as exc:
                result.malformed_count += 1
                result.errors.append(f"Invalid Sysmon XML: {exc}")
                return result
        else:
            try:
                loaded = json.loads(text)
                if isinstance(loaded, list):
                    records = loaded
                elif isinstance(loaded, dict):
                    records = [loaded]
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
            event_id = str(rec.get("EventID") or rec.get("event_id") or "")
            if not event_id:
                raise ValueError("Missing EventID")
            ts = parse_timestamp(rec.get("UtcTime") or rec.get("timestamp") or rec.get("TimeCreated"))
            category, action = SYSMON_EVENT_MAP.get(event_id, ("process", f"sysmon_event_{event_id}"))
            image = rec.get("Image") or rec.get("SourceImage")
            parent_image = rec.get("ParentImage")
            process_name = image.split("\\")[-1].split("/")[-1] if image else None
            parent_name = parent_image.split("\\")[-1].split("/")[-1] if parent_image else None

            event = NormalizedEvent(
                event_uid=make_event_uid("sysmon", rec, idx),
                timestamp=ts,
                source_type="sysmon",
                event_category=category,
                event_action=action,
                outcome="success",
                severity=str(rec.get("severity") or "info").lower(),
                host_name=rec.get("Computer") or rec.get("host_name"),
                user_name=rec.get("User") or rec.get("user_name"),
                src_ip=rec.get("SourceIp") or rec.get("src_ip"),
                src_port=safe_int(rec.get("SourcePort") or rec.get("src_port")),
                dst_ip=rec.get("DestinationIp") or rec.get("dst_ip"),
                dst_port=safe_int(rec.get("DestinationPort") or rec.get("dst_port")),
                protocol=rec.get("Protocol") or rec.get("protocol"),
                process_name=process_name,
                process_id=safe_int(rec.get("ProcessId") or rec.get("SourceProcessId")),
                parent_process_name=parent_name,
                command_line=rec.get("CommandLine") or rec.get("TargetImage"),
                domain=rec.get("QueryName") or rec.get("DestinationHostname"),
                file_hash=extract_hash(rec.get("Hashes") or rec.get("file_hash")),
                file_path=rec.get("TargetFilename") or image,
                event_code=event_id,
                scenario_tag=scenario_tag or rec.get("_scenario_tag"),
                is_simulated=is_simulated,
                ground_truth_label=rec.get("_ground_truth"),
                raw_event=rec,
            )
            result.events.append(event)
        except Exception as exc:
            result.malformed_count += 1
            result.errors.append(f"Sysmon record {idx}: {exc}")

    return result
