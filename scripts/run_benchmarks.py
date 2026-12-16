#!/usr/bin/env python3
"""Run reproducible detection quality, replay latency, and ML vs Rule benchmarks."""
import json
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))
sys.path.insert(0, str(ROOT_DIR / "scripts"))

from app.core.config import settings
from app.core.database import SessionLocal, init_db
from app.detection.evaluator import benchmark_detection_replay, run_rule_unit_tests
from app.detection.sigma_compat import load_rules_from_dir
from app.ml.anomaly_detector import compute_ml_vs_rule_metrics
from app.models.db_models import MLAnomalyRecord, SecurityEvent
from app.services.ingestion_service import load_showcase_scenario
import generate_scenario


def main() -> None:
    scenario_dir = ROOT_DIR / "data" / "scenarios" / "operation_midnight_pivot"
    if not (scenario_dir / "linux_auth.log").exists():
        generate_scenario.generate()
    init_db()
    db = SessionLocal()
    try:
        load_res = load_showcase_scenario(db, reset_first=True)
        rules = load_rules_from_dir(settings.rules_dir)
        events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()
        ml_records = db.query(MLAnomalyRecord).all()

        unit_tests = run_rule_unit_tests(rules)
        replay = benchmark_detection_replay(rules, events)
        ml_comp = compute_ml_vs_rule_metrics(ml_records)

        summary = {
            "scenario": load_res["scenario"],
            "events_ingested": len(events),
            "malformed_records_handled": sum(r["events_malformed"] for r in load_res["ingestion"]),
            "alerts_generated": load_res["alerts_created"],
            "rule_unit_tests": {
                "total_rules": unit_tests["total_rules"],
                "rules_passed": unit_tests["rules_passed"],
                "total_test_cases": unit_tests["total_test_cases"],
                "passed_test_cases": unit_tests["passed_test_cases"],
                "pass_rate": unit_tests["pass_rate"],
                "pysigma_validated_rules": sum(1 for r in rules if r.pysigma_valid),
            },
            "replay_detection_benchmark": replay,
            "ml_vs_rules_window_benchmark": ml_comp,
        }
        print(json.dumps(summary, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
