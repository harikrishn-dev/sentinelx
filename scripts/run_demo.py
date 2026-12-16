#!/usr/bin/env python3
"""One-command CLI showcase demonstration of SentinelX (Operation Midnight Pivot — Simulation)."""
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))
sys.path.insert(0, str(ROOT_DIR / "scripts"))

from app.core.database import SessionLocal, init_db
from app.models.db_models import DetectionAlert, InvestigationCase
from app.services.ingestion_service import load_showcase_scenario
from app.services.report_service import generate_incident_report
import generate_scenario


def main() -> None:
    print("=" * 72)
    print("SENTINELX — ONE-COMMAND SOC SHOWCASE DEMONSTRATION (SIMULATION)")
    print("=" * 72)
    scenario_dir = ROOT_DIR / "data" / "scenarios" / "operation_midnight_pivot"
    if not (scenario_dir / "linux_auth.log").exists():
        generate_scenario.generate()
    init_db()
    db = SessionLocal()
    try:
        res = load_showcase_scenario(db, reset_first=True)
        print(f"[1/5] STIX 2.1 Threat Intel imported: {res['stix_import']}")
        total_ev = sum(r["events_inserted"] for r in res["ingestion"])
        total_bad = sum(r["events_malformed"] for r in res["ingestion"])
        print(f"[2/5] Telemetry replayed: {total_ev} valid events, {total_bad} malformed records safely quarantined")
        print(f"[3/5] Detection Engine alerts generated: {res['alerts_created']}")
        print(f"[4/5] ML Anomaly Detector: {res['ml_summary']['anomalies_flagged']} anomalous windows / {res['ml_summary']['windows_scored']} total")

        case = db.query(InvestigationCase).filter(InvestigationCase.case_number == res["case_number"]).first()
        alerts = db.query(DetectionAlert).order_by(DetectionAlert.first_seen.asc()).all()
        print(f"[5/5] Active Investigation Case: {case.case_number} — {case.title}")
        print("\nTop Correlated Alerts:")
        for a in alerts[:8]:
            print(f"  - [{a.severity.upper():8s}] {a.rule_title} ({', '.join(a.mitre_techniques)})")

        report = generate_incident_report(db, case)
        out_path = ROOT_DIR / "docs" / "sample_incident_report.md"
        out_path.write_text(report["markdown"], encoding="utf-8")
        print(f"\nIncident report exported to: {out_path}")
        print("Start the full SOC web platform with: uvicorn app.main:app --app-dir backend --reload")
    finally:
        db.close()


if __name__ == "__main__":
    main()
