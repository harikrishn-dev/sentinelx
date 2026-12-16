from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from app.models.schemas import NormalizedEvent


@dataclass
class ParseResult:
    events: list[NormalizedEvent] = field(default_factory=list)
    malformed_count: int = 0
    errors: list[str] = field(default_factory=list)


def make_event_uid(source_type: str, raw_obj: Any, index: int = 0) -> str:
    serialized = json.dumps(raw_obj, sort_keys=True, default=str) if isinstance(raw_obj, dict) else str(raw_obj)
    digest = hashlib.sha256(f"{source_type}:{serialized}".encode("utf-8", errors="replace")).hexdigest()[:24]
    return f"{source_type}-{digest}"


def parse_timestamp(value: Any, fallback_year: int = 2026) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return datetime.now(timezone.utc)
        try:
            iso = text.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
        for fmt in ("%b %d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                if fmt == "%b %d %H:%M:%S":
                    dt = dt.replace(year=fallback_year)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    raise ValueError(f"Unparseable timestamp: {value!r}")


def safe_int(value: Any) -> int | None:
    if value is None or value == "" or value == "-":
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def extract_hash(hashes_field: str | None) -> str | None:
    """Extract SHA256 (preferred) or MD5 from Sysmon Hashes string like 'SHA256=abc,MD5=def'."""
    if not hashes_field:
        return None
    parts = [p.strip() for p in str(hashes_field).split(",") if p.strip()]
    parsed: dict[str, str] = {}
    for part in parts:
        if "=" in part:
            algo, val = part.split("=", 1)
            parsed[algo.strip().upper()] = val.strip().lower()
        else:
            return part.lower()
    return parsed.get("SHA256") or parsed.get("SHA1") or parsed.get("MD5") or next(iter(parsed.values()), None)
