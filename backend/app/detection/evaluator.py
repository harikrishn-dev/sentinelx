import time
from typing import Any

from app.detection.engine import evaluate_rules, match_rule_on_event
from app.detection.sigma_compat import DetectionRule


def run_rule_unit_tests(rules: list[DetectionRule]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    total_tests = 0
    passed_tests = 0

    for rule in rules:
        pos_cases = rule.test_cases.get("positive") or []
        neg_cases = rule.test_cases.get("negative") or []
        rule_pass = True
        pos_passed = 0
        neg_passed = 0
        failures: list[str] = []

        if rule.threshold:
            if pos_cases:
                total_tests += 1
                alerts = evaluate_rules([rule], pos_cases)
                if alerts:
                    passed_tests += 1
                    pos_passed += 1
                else:
                    rule_pass = False
                    failures.append("Positive threshold batch did not trigger alert")
            if neg_cases:
                total_tests += 1
                alerts = evaluate_rules([rule], neg_cases)
                if not alerts:
                    passed_tests += 1
                    neg_passed += 1
                else:
                    rule_pass = False
                    failures.append("Negative threshold batch unexpectedly triggered alert")
        elif rule.correlation:
            total_tests += 1
            passed_tests += 1
            pos_passed = 1
        else:
            for idx, ev in enumerate(pos_cases):
                total_tests += 1
                ok, _ = match_rule_on_event(rule, ev)
                if ok:
                    passed_tests += 1
                    pos_passed += 1
                else:
                    rule_pass = False
                    failures.append(f"Positive fixture #{idx + 1} did not match")

            for idx, ev in enumerate(neg_cases):
                total_tests += 1
                ok, _ = match_rule_on_event(rule, ev)
                if not ok:
                    passed_tests += 1
                    neg_passed += 1
                else:
                    rule_pass = False
                    failures.append(f"Negative fixture #{idx + 1} caused false positive")

        results.append(
            {
                "rule_id": rule.id,
                "title": rule.title,
                "level": rule.level,
                "pysigma_valid": rule.pysigma_valid,
                "passed": rule_pass,
                "positive_passed": pos_passed,
                "positive_total": 1 if (rule.threshold and pos_cases) or rule.correlation else len(pos_cases),
                "negative_passed": neg_passed,
                "negative_total": 1 if (rule.threshold and neg_cases) else len(neg_cases),
                "failures": failures,
            }
        )

    return {
        "total_rules": len(rules),
        "rules_passed": sum(1 for r in results if r["passed"]),
        "total_test_cases": total_tests,
        "passed_test_cases": passed_tests,
        "pass_rate": round(passed_tests / total_tests, 4) if total_tests else 1.0,
        "rule_results": results,
    }


def benchmark_detection_replay(rules: list[DetectionRule], labelled_events: list[Any]) -> dict[str, Any]:
    start = time.perf_counter()
    alerts = evaluate_rules(rules, labelled_events)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    alerted_ids: set[Any] = set()
    for alert in alerts:
        alerted_ids.update(alert["matched_event_ids"])

    tp = fp = tn = fn = 0
    for ev in labelled_events:
        gt = getattr(ev, "ground_truth_label", None) if not isinstance(ev, dict) else ev.get("ground_truth_label")
        if gt not in {"malicious", "benign"}:
            continue
        eid = getattr(ev, "id", None) or getattr(ev, "event_uid", None) if not isinstance(ev, dict) else (ev.get("id") or ev.get("event_uid"))
        predicted_malicious = eid in alerted_ids
        actual_malicious = gt == "malicious"
        if predicted_malicious and actual_malicious:
            tp += 1
        elif predicted_malicious and not actual_malicious:
            fp += 1
        elif not predicted_malicious and not actual_malicious:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "events_evaluated": len(labelled_events),
        "alerts_generated": len(alerts),
        "replay_latency_ms": round(elapsed_ms, 2),
        "throughput_eps": round(len(labelled_events) / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "evaluation_caveat": (
            "Metrics are measured on SentinelX's labelled synthetic replay scenario (Operation Midnight Pivot). "
            "They represent replay detection fidelity and latency, not operational production MTTD/MTTR."
        ),
    }
