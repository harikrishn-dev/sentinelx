import re
from typing import Any

from app.models.schemas import NormalizedEvent
from app.parsers.base import ParseResult, make_event_uid, parse_timestamp, safe_int

SYSLOG_HEADER_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>[\w.\-]+)\s+"
    r"(?P<proc>[\w\-/]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<msg>.+)$"
)

SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\w+)\s+for\s+(?:invalid user\s+)?(?P<user>[\w.\-]+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\w+)\s+for\s+(?P<user>[\w.\-]+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"(?P<user>[\w.\-]+)\s*:\s*(?:TTY=[^;]+\s*;\s*)?PWD=[^;]+\s*;\s*USER=(?P<target>[\w.\-]+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
SUDO_FAIL_RE = re.compile(
    r"(?P<user>[\w.\-]+)\s*:\s*.*(?:NOT in sudoers|authentication failure|incorrect password)"
)
USERADD_RE = re.compile(
    r"new user:\s+name=(?P<user>[\w.\-]+),\s+UID=(?P<uid>\d+)"
)


def parse_linux_auth(
    payload: str | list[dict[str, Any]],
    scenario_tag: str | None = None,
    is_simulated: bool = True,
) -> ParseResult:
    result = ParseResult()

    lines: list[tuple[str, str | None]] = []
    if isinstance(payload, str):
        for raw_line in payload.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            gt = None
            if " #gt=" in stripped:
                stripped, gt_part = stripped.rsplit(" #gt=", 1)
                gt = gt_part.strip()
            lines.append((stripped, gt))
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict) and "raw" in item:
                lines.append((str(item["raw"]), item.get("_ground_truth")))
            elif isinstance(item, str):
                lines.append((item, None))
            else:
                result.malformed_count += 1
                result.errors.append("Unsupported linux_auth list item")

    for idx, (line, gt_label) in enumerate(lines):
        match = SYSLOG_HEADER_RE.match(line)
        if not match:
            result.malformed_count += 1
            result.errors.append(f"Line {idx + 1}: unable to parse syslog header")
            continue

        try:
            ts = parse_timestamp(match.group("ts"))
            host = match.group("host")
            proc = match.group("proc")
            pid = safe_int(match.group("pid"))
            msg = match.group("msg")

            category = "authentication"
            action = "auth_event"
            outcome = "unknown"
            severity = "info"
            user_name = None
            src_ip = None
            src_port = None
            command_line = None

            if m := SSH_FAILED_RE.search(msg):
                action = "ssh_login_failed"
                outcome = "failure"
                severity = "low"
                user_name = m.group("user")
                src_ip = m.group("ip")
                src_port = safe_int(m.group("port"))
            elif m := SSH_ACCEPTED_RE.search(msg):
                action = "ssh_login_success"
                outcome = "success"
                user_name = m.group("user")
                src_ip = m.group("ip")
                src_port = safe_int(m.group("port"))
            elif m := SUDO_RE.search(msg):
                action = "sudo_command"
                outcome = "success"
                severity = "medium" if m.group("target") == "root" else "info"
                user_name = m.group("user")
                command_line = m.group("cmd").strip()
            elif m := SUDO_FAIL_RE.search(msg):
                action = "sudo_auth_failed"
                outcome = "failure"
                severity = "medium"
                user_name = m.group("user")
                command_line = msg
            elif m := USERADD_RE.search(msg):
                action = "user_created"
                outcome = "success"
                severity = "medium"
                user_name = m.group("user")
                command_line = msg
            else:
                action = f"{proc}_message"
                command_line = msg

            raw = {"raw_line": line, "process": proc, "host": host, "message": msg}
            result.events.append(
                NormalizedEvent(
                    event_uid=make_event_uid("linux_auth", raw, idx),
                    timestamp=ts,
                    source_type="linux_auth",
                    event_category=category,
                    event_action=action,
                    outcome=outcome,
                    severity=severity,
                    host_name=host,
                    user_name=user_name,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_port=22 if proc == "sshd" else None,
                    protocol="tcp" if proc == "sshd" else None,
                    process_name=proc,
                    process_id=pid,
                    command_line=command_line,
                    scenario_tag=scenario_tag,
                    is_simulated=is_simulated,
                    ground_truth_label=gt_label,
                    raw_event=raw,
                )
            )
        except Exception as exc:
            result.malformed_count += 1
            result.errors.append(f"Line {idx + 1}: {exc}")

    return result
