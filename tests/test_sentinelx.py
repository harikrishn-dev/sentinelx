import json
import os
from pathlib import Path
import sys
import tempfile

# Use isolated temporary SQLite DB for tests
_TEST_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
os.environ["SENTINELX_DATABASE_URL"] = f"sqlite:///{_TEST_DB.name}"

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402
import pytest  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.database import SessionLocal, init_db  # noqa: E402
from app.detection.evaluator import benchmark_detection_replay, run_rule_unit_tests  # noqa: E402
from app.detection.sigma_compat import load_rules_from_dir  # noqa: E402
from app.main import app  # noqa: E402
from app.parsers.registry import parse_telemetry  # noqa: E402
from app.services.ingestion_service import load_showcase_scenario  # noqa: E402


@pytest.fixture(scope="module")
def client():
    init_db()
    with TestClient(app) as c:
        yield c


def test_parsers_sysmon_xml_and_json():
    xml_payload = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>1</EventID>
        <TimeCreated SystemTime="2026-12-16T02:16:00Z"/>
        <Computer>win-test-01</Computer>
      </System>
      <EventData>
        <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
        <Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="CommandLine">powershell.exe -EncodedCommand SQBFAFgA</Data>
        <Data Name="User">CORP\\tester</Data>
        <Data Name="Hashes">SHA256=abc123def456</Data>
      </EventData>
    </Event>
    """
    src, res = parse_telemetry("auto", xml_payload)
    assert src == "sysmon"
    assert len(res.events) == 1
    assert res.malformed_count == 0
    ev = res.events[0]
    assert ev.process_name == "powershell.exe"
    assert ev.parent_process_name == "cmd.exe"
    assert ev.file_hash == "abc123def456"
    assert ev.raw_event["Computer"] == "win-test-01"


def test_parsers_linux_auth_and_malformed_handling():
    payload = "\n".join(
        [
            "2026-12-16T02:10:00Z bastion-lnx-01 sshd[101]: Failed password for root from 198.51.100.77 port 55100 ssh2",
            "MALFORMED_LINE_NO_TIMESTAMP",
            "2026-12-16T02:11:00Z bastion-lnx-01 sudo[102]: ops_admin : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        ]
    )
    src, res = parse_telemetry("linux_auth", payload)
    assert src == "linux_auth"
    assert len(res.events) == 2
    assert res.malformed_count == 1
    assert res.events[0].event_action == "ssh_login_failed"
    assert res.events[0].src_ip == "198.51.100.77"
    assert res.events[1].event_action == "sudo_command"


def test_parsers_suricata_and_zeek():
    suri = json.dumps(
        {
            "timestamp": "2026-12-16T02:18:00Z",
            "event_type": "alert",
            "src_ip": "10.24.10.44",
            "dest_ip": "203.0.113.42",
            "dest_port": 4444,
            "proto": "TCP",
            "alert": {"signature_id": 2024991, "signature": "ET MALWARE Sim Beacon", "severity": 1},
        }
    )
    src, res = parse_telemetry("auto", suri)
    assert src == "suricata"
    assert len(res.events) == 1
    assert res.events[0].severity == "critical"

    zeek = json.dumps(
        {
            "ts": 1797387480.0,
            "_path": "conn",
            "id.orig_h": "10.24.10.44",
            "id.orig_p": 49901,
            "id.resp_h": "203.0.113.42",
            "id.resp_p": 4444,
            "proto": "tcp",
            "orig_bytes": 18500000,
            "resp_bytes": 4200,
            "conn_state": "SF",
        }
    )
    src_z, res_z = parse_telemetry("auto", zeek)
    assert src_z == "zeek"
    assert len(res_z.events) == 1
    assert res_z.events[0].bytes_sent == 18500000


def test_all_detection_rules_pass_positive_and_negative_fixtures():
    rules = load_rules_from_dir(settings.rules_dir)
    assert len(rules) >= 12
    report = run_rule_unit_tests(rules)
    assert report["pass_rate"] == 1.0, f"Rule unit test failures: {report['rule_results']}"
    assert report["rules_passed"] == len(rules)
    # Verify pySigma validated standard Sigma rules
    pysigma_count = sum(1 for r in rules if r.pysigma_valid)
    assert pysigma_count >= 10


def test_showcase_scenario_end_to_end_api(client: TestClient):
    resp = client.post("/api/v1/demo/load?reset=true")
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_simulated"] is True
    assert data["alerts_created"] >= 8
    assert data["stix_import"]["imported"] >= 1 or data["stix_import"]["skipped_or_updated"] >= 1
    assert data["case_number"] == "INC-2026-001"

    # Overview KPIs
    ov = client.get("/api/v1/overview").json()
    assert ov["kpis"]["total_events"] >= 200
    assert ov["kpis"]["total_alerts"] >= 8
    assert ov["kpis"]["open_investigations"] >= 1

    # Events explorer + enriched filter
    evs = client.get("/api/v1/events?only_enriched=true").json()
    assert evs["total"] >= 3

    # Alerts & correlation alert present
    alerts = client.get("/api/v1/alerts").json()
    rule_ids = {a["rule_id"] for a in alerts["items"]}
    assert "sx-001-ssh-brute-force" in rule_ids
    assert "sx-004-encoded-powershell" in rule_ids
    assert "sx-012-multistage-correlation" in rule_ids

    # Attack Correlation Graph
    graph = client.get("/api/v1/graph").json()
    assert graph["stats"]["total_nodes"] >= 10
    assert graph["stats"]["total_edges"] >= 10
    assert len(graph["clusters"]) >= 1
    assert len(graph["timeline"]) >= 5

    # MITRE ATT&CK Coverage + Navigator export
    cov = client.get("/api/v1/mitre/coverage").json()
    assert cov["summary"]["covered_by_rules"] >= 8
    assert cov["summary"]["detected_in_telemetry"] >= 6
    nav = client.get("/api/v1/mitre/navigator-layer").json()
    assert nav["domain"] == "enterprise-attack"
    assert nav["versions"]["layer"] == "4.5"
    assert len(nav["techniques"]) >= 8

    # Threat Intelligence
    ti = client.get("/api/v1/threat-intel/indicators").json()
    assert ti["total"] >= 5

    # Case management workflow: create note, update status, export incident report
    cases = client.get("/api/v1/cases").json()
    case_id = cases["items"][0]["id"]
    note_resp = client.post(
        f"/api/v1/cases/{case_id}/notes",
        json={"author": "Test Analyst", "content": "Verified C2 beacon correlation."},
    )
    assert note_resp.status_code == 200
    assert len(note_resp.json()["notes"]) >= 2

    report = client.get(f"/api/v1/cases/{case_id}/report").json()
    assert "Incident Investigation Report" in report["markdown"]
    assert report["structured"]["alert_count"] >= 5

    # Rule Lab live test endpoint
    test_resp = client.post(
        "/api/v1/rules/test",
        json={
            "rule_yaml": (settings.rules_dir / "sx_004_encoded_powershell.yml").read_text(encoding="utf-8"),
            "sample_events": [
                {"source_type": "sysmon", "event_category": "process", "process_name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand AAAA"},
                {"source_type": "sysmon", "event_category": "process", "process_name": "powershell.exe", "command_line": "powershell.exe -Command Get-Process"},
            ],
        },
    )
    assert test_resp.status_code == 200
    assert test_resp.json()["alerts_triggered"] == 1

    # ML Anomaly Explorer & comparison metrics
    ml = client.get("/api/v1/ml/anomalies").json()
    assert ml["total_windows"] >= 10
    assert ml["anomalies_flagged"] >= 2
    assert ml["comparison"]["labelled_windows"] >= 10

    # Detection benchmark endpoint
    bench = client.get("/api/v1/rules/benchmark").json()
    assert bench["unit_tests"]["pass_rate"] == 1.0
    assert bench["replay_benchmark"]["precision"] >= 0.9
    assert bench["replay_benchmark"]["false_positive_rate"] <= 0.05
