"""Mandatory evaluation cases Baseline and T1-T6 through the live replay API (D5).

Expected rules, alerts and forbidden strings come from fixtures/expected.json.
Expected per-line detections come from the offline engine, which honours the
fixtures' time offsets; live replay is a burst, so it may flag more, never less.
The offline 8/8 result itself is asserted by tests/test_b_evaluate.py.
"""
import json

import pytest

from tests.conftest import FIXTURES
from tools.evaluate import BASE_TS, SEV_ORDER, to_raw

CASES = {"T1": "t1_scanner.jsonl", "T2": "t2_credstuff.jsonl", "T3": "t3_enum.jsonl",
         "T4": "t4_injection.jsonl", "T5": "t5_ratespike.jsonl"}


def _lines(name):
    return [json.loads(x) for x in (FIXTURES / name).read_text(encoding="utf-8").splitlines()]


def _offline(name):
    """(rules per line, highest severity) from the pure engine, using the `t` offsets."""
    from app.engine.fingerprint import compute_fingerprint
    from app.engine.normalize import normalize_request
    from app.engine.rules import DEFAULT_CONFIG, evaluate_rules
    from app.engine.scoring import decide

    recent, per_line, severities = [], [], []
    for item in _lines(name):
        req = normalize_request(to_raw(item), now=BASE_TS + float(item["t"]))
        fp = compute_fingerprint(req, recent)
        results = evaluate_rules(req, fp, recent, DEFAULT_CONFIG)
        per_line.append({r.rule_id for r in results if r.triggered})
        severities.append(decide(req, fp, results).severity)
        recent.append(req)
    return per_line, max(severities, key=SEV_ORDER.index)


def _run(login, replay, load_fixture, name):
    client, csrf = login("analyst")
    response = replay(client, csrf, load_fixture(name), name)
    assert response.status_code == 200, response.text
    return client, response.json()


def _max_severity(results):
    return max((r["severity"] for r in results), key=SEV_ORDER.index)


def _rules(results):
    return sorted({rule for r in results for rule in r["triggered_rules"]})


@pytest.mark.parametrize("case", CASES)
def test_detection_case(case, login, replay, load_fixture, expected, db, record):
    name = CASES[case]
    spec = expected[name]
    assert spec["case"] == case
    offline_lines, offline_max = _offline(name)
    client, body = _run(login, replay, load_fixture, name)
    results = body["results"]
    rule = spec["expected_rules"][0]
    expected_lines = [i for i, rules in enumerate(offline_lines, 1) if rule in rules]
    live_lines = [i for i, r in enumerate(results, 1) if rule in r["triggered_rules"]]
    alerts = client.get("/api/alerts").json()["items"]

    detail = client.get(f"/api/requests/{results[live_lines[0] - 1]['request_id']}").json() if live_lines else {}
    evidence = next((r for r in detail.get("rule_results", []) if r["rule_id"] == rule), {})
    record(
        case,
        input=f"{name}, {len(_lines(name))} lines",
        expected=f"{rule} on lines {expected_lines}; severity at least {offline_max}; "
                 f"alert: {spec['expect_alert']}",
        actual=f"{rule} on lines {live_lines}; all rules {_rules(results)}; "
               f"max severity {_max_severity(results)}; alerts {len(alerts)}",
        evidence=[f"line {live_lines[:1]} fingerprint {results[live_lines[0] - 1]['fingerprint_id']}"
                  if live_lines else "no triggering line",
                  f"rule_results: {rule} v{evidence.get('rule_version')} threshold {evidence.get('threshold')}: "
                  f"{evidence.get('reason')}"],
    )

    assert body["replayed"] == len(_lines(name)) == db.count("requests_log")
    assert expected_lines and set(expected_lines) <= set(live_lines)
    assert evidence["triggered"] == 1 and evidence["reason"].startswith(rule)
    assert evidence["rule_version"] == "1.0" and evidence["threshold"] > 0
    assert json.loads(evidence["evidence_json"])["request_ids"]
    assert SEV_ORDER.index(_max_severity(results)) >= SEV_ORDER.index(offline_max)
    if spec["expect_alert"]:
        returned = {r["alert_id"] for r in results if r["alert_id"]}
        assert returned and returned == {a["id"] for a in alerts}
        assert any(a["rule_id"] == rule for a in alerts)


def test_baseline_normal_traffic(login, replay, load_fixture, expected, record):
    name = "normal.jsonl"
    assert expected[name]["expect_alert"] is False
    client, body = _run(login, replay, load_fixture, name)
    results = body["results"]
    alerts = client.get("/api/alerts").json()["items"]
    serious = [a for a in alerts if SEV_ORDER.index(a["severity"]) >= SEV_ORDER.index("high")]
    record(
        "Baseline",
        input=f"{name}, {len(_lines(name))} benign lines",
        expected="replay completes; no alert of severity high or critical",
        actual=f"replayed {body['replayed']}; rules triggered {_rules(results) or 'none'}; "
               f"max severity {_max_severity(results)}; alerts {len(alerts)}",
        evidence=[f"high or critical alerts: {len(serious)}"],
    )
    assert body["replayed"] == len(_lines(name))
    assert serious == []


# ---------- T6 privacy redaction ----------

TABLES = ("users", "sessions", "requests_log", "rule_results", "decisions", "alerts",
          "audit_events", "fingerprints", "rule_config", "decoy_endpoints", "synthetic_records")


def _surfaces(login, replay_body, db):
    """Every place a stored value can be read: all tables, API responses, exports."""
    surfaces = {"replay response": replay_body}
    for table in TABLES:
        surfaces[f"table {table}"] = json.dumps(db.rows(f"SELECT * FROM {table}"))
    for role in ("admin", "analyst", "viewer"):
        client, _ = login(role)
        urls = ["/api/requests", "/api/alerts", "/api/stats"]
        if role != "viewer":
            rows = db.rows("SELECT request_id, fingerprint_id FROM requests_log")
            urls += ["/api/fingerprints", "/api/export?format=json", "/api/export?format=csv"]
            urls += [f"/api/requests/{r['request_id']}" for r in rows]
            urls += sorted({f"/api/fingerprints/{r['fingerprint_id']}/timeline" for r in rows})
        if role == "admin":
            urls.append("/api/admin/audit")
        for url in urls:
            response = client.get(url)
            assert response.status_code == 200, (role, url)
            surfaces[f"{role} GET {url}"] = response.text
    return surfaces


def test_t6_no_forbidden_string_anywhere(login, replay, load_fixture, expected, db, record):
    name = "t6_privacy.jsonl"
    forbidden = expected[name]["forbidden_strings"]
    client, body = _run(login, replay, load_fixture, name)
    surfaces = _surfaces(login, json.dumps(body), db)
    leaks = sorted((s, where) for s in forbidden for where, text in surfaces.items() if s in text)
    stored = db.rows("SELECT headers_json, query_json, body_excerpt FROM requests_log")
    marked = sum(json.dumps(row).count("[REDACTED]") for row in stored)
    record(
        "T6",
        input=f"{name}, {len(_lines(name))} lines carrying {len(forbidden)} fake secrets",
        expected="no forbidden string in any table, API response or export",
        actual=f"{len(leaks)} leaks; {marked} [REDACTED] markers stored",
        evidence=[f"searched {len(TABLES)} tables, API responses for 3 roles, JSON and CSV export"],
    )
    assert body["replayed"] == len(_lines(name))
    assert len(forbidden) == 6 and all(s in (FIXTURES / name).read_text(encoding="utf-8") for s in forbidden)
    assert leaks == []
    assert marked >= len(forbidden)


@pytest.mark.xfail(strict=True, reason="G-17 secret in the request path is stored raw (fix/b-redaction-path)")
def test_t6_secret_in_path_is_redacted(login, replay, db, sim_ip):
    client, csrf = login("analyst")
    body = replay(client, csrf, [{"path": "/login?password=FAKE-path-secret", "sim_ip": sim_ip}]).json()
    surfaces = _surfaces(login, json.dumps(body), db)
    assert [w for w, text in surfaces.items() if "FAKE-path-secret" in text] == []


@pytest.mark.xfail(strict=True, reason="G-21 redaction misses secret field names, formats and headers (fix/a-redaction-keys)")
@pytest.mark.parametrize("line", [
    {"body": "client_secret=FAKE-extra-secret"},
    {"body": '{"password": ["x", "FAKE-extra-secret"]}'},
    {"headers": {"api-key": "FAKE-extra-secret"}},
], ids=["form-key", "json-array", "header"])
def test_t6_extra_secret_variants_are_redacted(login, replay, db, sim_ip, line):
    client, csrf = login("analyst")
    body = replay(client, csrf, [{"method": "POST", "path": "/api/v1/login", "sim_ip": sim_ip, **line}]).json()
    surfaces = _surfaces(login, json.dumps(body), db)
    assert [w for w, text in surfaces.items() if "FAKE-extra-secret" in text] == []
