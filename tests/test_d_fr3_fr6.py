"""FR-3 fingerprinting, FR-4 explainable results, FR-5 alerts, FR-6 timeline (D4)."""
import json
import re

import pytest

SQLI = {"id": "' OR '1'='1"}


@pytest.fixture()
def analyst(login, replay):
    client, csrf = login("analyst")
    return client, csrf, lambda lines: replay(client, csrf, lines).json()["results"]


def test_fingerprint_is_stored_with_components(analyst, sim_ip, db):
    out = analyst[2]([{"path": "/a", "sim_ip": sim_ip, "sim_ua": "curl/8.0"}])[0]
    assert re.fullmatch(r"fp-[0-9a-f]{12}", out["fingerprint_id"])
    row = db.one("SELECT * FROM fingerprints WHERE fingerprint_id = ?", (out["fingerprint_id"],))
    assert row["version"] == "fp-1.0" and row["request_count"] == 1
    components = json.loads(row["components_json"])
    assert set(components) == {"header_order_hash", "ua_family", "timing_bucket", "path_seq_hash"}
    assert components["ua_family"] == "curl"


def test_same_actor_keeps_one_fingerprint(analyst, sim_ip, db):
    out = analyst[2]([{"path": "/a", "sim_ip": sim_ip}, {"path": "/b", "sim_ip": sim_ip}])
    assert out[0]["fingerprint_id"] == out[1]["fingerprint_id"]
    assert db.one("SELECT request_count FROM fingerprints")["request_count"] == 2


@pytest.mark.parametrize("difference", [
    {"sim_ua": "Go-http-client/1.1"},
    {"headers": [["accept", "*/*"]]},
    {"sim_ip": "10.213.0.1"},
])
def test_different_actor_gets_a_different_fingerprint(analyst, sim_ip, difference):
    base = {"path": "/a", "sim_ip": sim_ip, "sim_ua": "curl/8.0"}
    out = analyst[2]([base, {**base, **difference}])
    assert out[0]["fingerprint_id"] != out[1]["fingerprint_id"]


def test_header_order_changes_the_fingerprint(analyst, sim_ip):
    pair = [["accept", "*/*"], ["accept-language", "en"]]
    out = analyst[2]([{"path": "/a", "sim_ip": sim_ip, "headers": pair},
                      {"path": "/a", "sim_ip": sim_ip, "headers": pair[::-1]}])
    assert out[0]["fingerprint_id"] != out[1]["fingerprint_id"]


def test_every_rule_result_is_explainable(analyst, sim_ip):
    out = analyst[2]([{"path": "/x", "query": SQLI, "sim_ip": sim_ip}])[0]
    detail = analyst[0].get(f"/api/requests/{out['request_id']}").json()
    results = detail["rule_results"]
    assert {r["rule_id"] for r in results} == {
        "scanner", "cred_stuffing", "enumeration", "injection", "rate_spike"}
    for r in results:
        assert r["rule_version"] == "1.0" and r["threshold"] > 0 and r["reason"].startswith(r["rule_id"])
        assert isinstance(json.loads(r["evidence_json"]), dict)
    assert detail["decision"]["severity"] == out["severity"]


def test_alert_created_with_evidence_and_open(analyst, sim_ip):
    out = analyst[2]([{"path": "/x", "query": SQLI, "sim_ip": sim_ip}])[0]
    alert = next(a for a in analyst[0].get("/api/alerts").json()["items"] if a["id"] == out["alert_id"])
    assert alert["status"] == "open" and alert["rule_id"] == "injection"
    assert alert["fingerprint_id"] == out["fingerprint_id"]
    assert out["request_id"] in json.loads(alert["evidence_ids_json"])


def test_acknowledge_alert(analyst, sim_ip, post_csrf):
    client, csrf, send = analyst
    alert_id = send([{"path": "/x", "query": SQLI, "sim_ip": sim_ip}])[0]["alert_id"]
    refused = post_csrf(client, csrf, f"/api/alerts/{alert_id}/ack", json={"confirm": False})
    assert refused.status_code == 400
    assert post_csrf(client, csrf, f"/api/alerts/{alert_id}/ack", json={}).status_code == 400
    assert client.get("/api/alerts?status=open").json()["items"]
    done = post_csrf(client, csrf, f"/api/alerts/{alert_id}/ack", json={"confirm": True})
    assert done.json() == {"status": "acknowledged", "alert_id": alert_id}
    assert client.get("/api/alerts?status=open").json()["items"] == []
    acked = client.get("/api/alerts?status=ack").json()["items"][0]
    assert acked["ack_by"] == "analyst"


def test_acknowledge_unknown_alert_is_404(analyst, post_csrf):
    client, csrf, _ = analyst
    response = post_csrf(client, csrf, "/api/alerts/no-such-alert/ack", json={"confirm": True})
    assert response.status_code == 404


def test_timeline_is_ordered_and_limited_to_the_actor(analyst, sim_ip):
    out = analyst[2]([{"path": f"/step{i}", "sim_ip": sim_ip} for i in range(5)]
                     + [{"path": "/other", "sim_ip": "10.213.0.2"}])
    body = analyst[0].get(f"/api/fingerprints/{out[0]['fingerprint_id']}/timeline").json()
    stamps = [e["ts"] for e in body["timeline"]]
    assert stamps == sorted(stamps)
    assert [e["path"] for e in body["timeline"]] == [f"/step{i}" for i in range(5)]
    assert body["fingerprint"]["request_count"] == 5


def test_unknown_timeline_and_request_are_404(analyst):
    for url in ("/api/fingerprints/fp-000000000000/timeline", "/api/requests/no-such-id"):
        response = analyst[0].get(url)
        assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND"


def test_stats_match_the_database(analyst, sim_ip, db):
    analyst[2]([{"path": "/x", "query": SQLI, "sim_ip": sim_ip}, {"path": "/ok", "sim_ip": "10.213.0.3"}])
    stats = analyst[0].get("/api/stats").json()
    assert stats["total_requests"] == db.count("requests_log") == 2
    assert stats["open_alerts"] == db.count("alerts") == 1
    assert sum(r["count"] for r in stats["by_severity"]) == 2
    assert {r["rule_id"]: r["count"] for r in stats["by_rule"]} == {"injection": 1}


def test_request_filters(analyst, sim_ip):
    out = analyst[2]([{"path": "/x", "query": SQLI, "sim_ip": sim_ip}, {"path": "/ok", "sim_ip": "10.213.0.4"}])
    client = analyst[0]

    def ids(**params):
        return {i["request_id"] for i in client.get("/api/requests", params=params).json()["items"]}

    attack, benign = out[0]["request_id"], out[1]["request_id"]
    assert ids(rule="injection") == {attack}
    assert ids(severity=out[0]["severity"]) == {attack}
    assert ids(fp=out[1]["fingerprint_id"]) == {benign}
    assert ids(**{"from": 0}) == {attack, benign} and ids(to=0) == set()


@pytest.mark.parametrize("page", [0, 1001, "x"])
def test_page_bounds(analyst, page):
    assert analyst[0].get("/api/requests", params={"page": page}).status_code == 422


def test_pagination_is_50_per_page(analyst, sim_ip):
    analyst[2]([{"path": f"/n{i}", "sim_ip": sim_ip} for i in range(51)])
    assert len(analyst[0].get("/api/requests").json()["items"]) == 50
    assert len(analyst[0].get("/api/requests?page=2").json()["items"]) == 1
