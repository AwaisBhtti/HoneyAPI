"""Offline evaluation of the HoneyAPI engine against the labelled fixtures (Role B).

Run from the project root:   python tools/evaluate.py

Writes docs/eval_results.json and prints a summary. Exit code 1 if any case fails.
Everything is local and offline: fixtures go through normalize -> fingerprint ->
rules -> decide -> maybe_alert. Fresh state for every fixture file.
"""
from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.engine.alerts import maybe_alert  # noqa: E402
from app.engine.fingerprint import compute_fingerprint  # noqa: E402
from app.engine.models import RawRequest, ValidationError  # noqa: E402
from app.engine.normalize import normalize_request  # noqa: E402
from app.engine.rules import DEFAULT_CONFIG, evaluate_rules  # noqa: E402
from app.engine.scoring import decide  # noqa: E402

FIXTURES = ROOT / "fixtures"
OUT_FILE = ROOT / "docs" / "eval_results.json"
BASE_TS = 1_700_000_000.0
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def to_raw(d: dict) -> RawRequest:
    headers = [("user-agent", str(d.get("sim_ua") or "HoneyAPI-Replay/1.0"))]
    extra = d.get("headers") or {}
    headers += [(str(k), str(v)) for k, v in (extra.items() if isinstance(extra, dict) else extra)]
    return RawRequest(
        src_ip=str(d.get("sim_ip") or "127.0.0.1"),
        method=str(d.get("method", "GET")),
        path=str(d.get("path", "")),
        query={str(k): str(v) for k, v in (d.get("query") or {}).items()},
        headers=headers,
        body_text=str(d.get("body") or ""),
    )


def ratio(a: float, b: float) -> float | None:
    return round(a / b, 4) if b else None


def confusion(rows: list[tuple[str, bool]]) -> dict:
    """rows: (label, flagged)."""
    tp = sum(1 for lab, f in rows if lab == "malicious" and f)
    fn = sum(1 for lab, f in rows if lab == "malicious" and not f)
    fp = sum(1 for lab, f in rows if lab == "benign" and f)
    tn = sum(1 for lab, f in rows if lab == "benign" and not f)
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
    }


def run_fixture(name: str, spec: dict) -> dict:
    recent, alerts = [], []
    triggered_rules: dict[str, int] = {}
    max_sev = "info"
    rows: list[tuple[str, bool]] = []
    sessions: dict[str, list[tuple[str, bool]]] = {}
    latencies: list[float] = []
    stored_blob: list[str] = []
    evidence: list[str] = []

    for raw_line in (FIXTURES / name).read_text(encoding="utf-8").splitlines():
        d = json.loads(raw_line)
        start = time.perf_counter()
        req = normalize_request(to_raw(d), now=BASE_TS + float(d["t"]))
        fp = compute_fingerprint(req, recent)
        results = evaluate_rules(req, fp, recent, DEFAULT_CONFIG)
        decision = decide(req, fp, results)
        alert = maybe_alert(decision, alerts, now=req.ts)
        latencies.append((time.perf_counter() - start) * 1000.0)

        if alert:
            alerts.append(alert)
        fired = [r for r in results if r.triggered]
        for r in fired:
            triggered_rules[r.rule_id] = triggered_rules.get(r.rule_id, 0) + 1
        if SEV_ORDER.index(decision.severity) > SEV_ORDER.index(max_sev):
            max_sev = decision.severity
        if fired and len(evidence) < 2:
            evidence.append(fired[0].reason)

        flagged = bool(fired)
        rows.append((d["label"], flagged))
        sessions.setdefault(req.src_ip, []).append((d["label"], flagged))
        stored_blob.append(json.dumps([req.path, req.raw_path, req.query, req.headers, req.body_excerpt]))
        recent.append(req)

    session_rows = [
        ("malicious" if any(lab == "malicious" for lab, _ in s) else "benign", any(f for _, f in s))
        for s in sessions.values()
    ]
    expected_rules = sorted(spec.get("expected_rules", []))
    got_rules = sorted(triggered_rules)
    leaks = [s for s in spec.get("forbidden_strings", []) if s in "".join(stored_blob)]
    passed = (got_rules == expected_rules
              and (len(alerts) > 0) == spec.get("expect_alert", False)
              and not leaks)
    return {
        "fixture": name, "case": spec["case"], "requests": len(rows),
        "expected_rules": expected_rules, "triggered_rules": got_rules,
        "requests_flagged_per_rule": triggered_rules,
        "expected_alert": spec.get("expect_alert", False), "alerts_raised": len(alerts),
        "max_severity": max_sev, "secrets_leaked": leaks,
        "evidence": evidence, "result": "PASS" if passed else "FAIL",
        "_rows": rows, "_session_rows": session_rows, "_latencies": latencies,
    }


def run_malformed(spec: dict) -> dict:
    rejected: list[int] = []
    lines = (FIXTURES / "malformed.jsonl").read_text(encoding="utf-8").splitlines()
    for idx, text in enumerate(lines, start=1):
        try:
            item = json.loads(text)
            if not isinstance(item, dict):
                raise ValidationError("not an object")
            normalize_request(to_raw(item))
        except (json.JSONDecodeError, ValidationError):
            rejected.append(idx)
    expected = spec["expect_reject_lines"]
    return {
        "fixture": "malformed.jsonl", "case": spec["case"], "requests": len(lines),
        "expected_rejected_lines": expected, "rejected_lines": rejected,
        "result": "PASS" if rejected == expected else "FAIL",
    }


def run_evaluation() -> dict:
    expected = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
    cases, all_rows, all_sessions, latencies = [], [], [], []
    coverage = {rule: {"expected_in_fixtures": 0, "detected_in_fixtures": 0, "requests_flagged": 0}
                for rule in DEFAULT_CONFIG}

    for name, spec in expected.items():
        if name == "malformed.jsonl":
            cases.append(run_malformed(spec))
            continue
        res = run_fixture(name, spec)
        all_rows += res.pop("_rows")
        all_sessions += res.pop("_session_rows")
        latencies += res.pop("_latencies")
        for rule in spec.get("expected_rules", []):
            coverage[rule]["expected_in_fixtures"] += 1
            coverage[rule]["detected_in_fixtures"] += int(rule in res["triggered_rules"])
        for rule, n in res["requests_flagged_per_rule"].items():
            coverage[rule]["requests_flagged"] += n
        cases.append(res)

    lat = sorted(latencies)
    p95 = lat[max(0, math.ceil(0.95 * len(lat)) - 1)] if lat else None
    return {
        "cases": cases,
        "summary": {
            "cases_passed": sum(c["result"] == "PASS" for c in cases),
            "cases_total": len(cases),
        },
        "request_level": confusion(all_rows),
        "session_level": confusion(all_sessions),
        "rule_coverage": coverage,
        "decision_latency_ms": {
            "samples": len(lat),
            "mean": round(sum(lat) / len(lat), 4) if lat else None,
            "p95": round(p95, 4) if p95 is not None else None,
            "max": round(lat[-1], 4) if lat else None,
        },
        "notes": ("request_level counts every request; early requests of an attack come before a "
                  "threshold is crossed and are counted as FN. session_level counts an actor as "
                  "detected if any of its requests was flagged. Latency is the engine only "
                  "(normalize..alert), no network or database."),
    }


def main() -> int:
    report = run_evaluation()
    OUT_FILE.parent.mkdir(exist_ok=True)
    OUT_FILE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"{'fixture':22s}{'case':10s}{'expected':18s}{'triggered':26s}{'alerts':7s}result")
    for c in report["cases"]:
        if "triggered_rules" in c:
            print(f"{c['fixture']:22s}{c['case']:10s}{','.join(c['expected_rules']) or '-':18s}"
                  f"{','.join(c['triggered_rules']) or '-':26s}{c['alerts_raised']:<7d}{c['result']}")
        else:
            print(f"{c['fixture']:22s}{c['case']:10s}{'reject ' + str(c['expected_rejected_lines']):44s}{'':7s}{c['result']}")
    for level in ("request_level", "session_level"):
        m = report[level]
        print(f"\n{level}: TP={m['TP']} FP={m['FP']} FN={m['FN']} TN={m['TN']} "
              f"precision={m['precision']} recall={m['recall']} FPR={m['false_positive_rate']} FNR={m['false_negative_rate']}")
    lat = report["decision_latency_ms"]
    print(f"\nlatency: mean={lat['mean']} ms  p95={lat['p95']} ms  max={lat['max']} ms  (n={lat['samples']})")
    s = report["summary"]
    print(f"\n{s['cases_passed']}/{s['cases_total']} cases passed -> wrote {OUT_FILE.relative_to(ROOT)}")
    return 0 if s["cases_passed"] == s["cases_total"] else 1


if __name__ == "__main__":
    sys.exit(main())