"""FR-7 sanitized export (D4)."""
import csv
import io
import json

import pytest

FIELDS = ["request_id", "ts", "method", "path", "fingerprint_id", "total_score", "severity",
          "recommended_action", "rule_id", "rule_version", "reason"]


@pytest.fixture()
def analyst(login, replay):
    client, csrf = login("analyst")
    return client, lambda lines: replay(client, csrf, lines).json()["results"]


LINES = [
    {"path": "/x", "query": {"id": "' OR '1'='1"}, "sim_ip": "10.214.0.1", "body": "note=EXPORT-BODY"},
    {"path": "/ok", "sim_ip": "10.214.0.2", "headers": {"x-note": "EXPORT-HEADER"}},
]


def test_json_export(analyst):
    client, send = analyst
    send(LINES)
    response = client.get("/api/export?format=json")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["content-disposition"] == "attachment; filename=honeyapi_export.json"
    body = response.json()
    assert body["count"] == len(body["items"]) == 2
    assert all(list(item) == FIELDS for item in body["items"])


def test_csv_export(analyst):
    client, send = analyst
    send(LINES)
    response = client.get("/api/export?format=csv")
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == "attachment; filename=honeyapi_export.csv"
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 2 and list(rows[0]) == FIELDS


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_export_omits_source_ip_body_headers_and_query(analyst, fmt):
    client, send = analyst
    send(LINES)
    text = client.get(f"/api/export?format={fmt}").text
    for hidden in ("10.214.0.", "EXPORT-BODY", "EXPORT-HEADER", "' OR '1'='1", "src_ip"):
        assert hidden not in text


@pytest.mark.xfail(strict=True, reason="G-25 rule reasons put the source address into the export")
@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_export_reasons_do_not_name_the_source_address(analyst, fmt):
    client, send = analyst
    send([{"path": p, "sim_ip": "10.214.9.9"} for p in ("/.env", "/admin", "/wp-login.php", "/backup.zip")])
    assert "10.214.9.9" not in client.get(f"/api/export?format={fmt}").text


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_export_redacts_secrets_in_path(analyst, db, fmt):
    """Export applies its own redaction, even to a value that reached storage."""
    client, send = analyst
    request_id = send([{"path": "/x", "sim_ip": "10.214.0.3"}])[0]["request_id"]
    db.run("UPDATE requests_log SET path = '/x?password=EXPORT-PATH-SECRET' WHERE request_id = ?", (request_id,))
    text = client.get(f"/api/export?format={fmt}").text
    assert "EXPORT-PATH-SECRET" not in text and "[REDACTED]" in text


def test_export_is_audited(analyst, audit_since):
    client, send = analyst
    send(LINES)
    client.get("/api/export?format=json&fp=fp-none")
    event = audit_since(action="EXPORT")[0]
    assert (event["actor"], event["target"]) == ("analyst", "json")
    assert json.loads(event["detail_json"]) == {"count": 0, "fp": "fp-none"}


def test_export_filters(analyst):
    client, send = analyst
    out = send(LINES)
    only = client.get("/api/export", params={"fp": out[0]["fingerprint_id"]}).json()
    assert [i["request_id"] for i in only["items"]] == [out[0]["request_id"]]
    assert client.get("/api/export", params={"to": 0}).json()["count"] == 0


@pytest.mark.parametrize("fmt", ["xml", "JSON", "csv;x", ""])
def test_unknown_format_is_422(analyst, fmt):
    response = analyst[0].get("/api/export", params={"format": fmt})
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_FAILED"


@pytest.mark.parametrize("role", ["viewer", None])
def test_export_refused_to_viewer_and_anonymous(login, anon, role):
    client = login(role)[0] if role else anon
    response = client.get("/api/export")
    assert response.status_code == (403 if role else 401)
    assert "request_id" not in response.text


def test_export_csv_cells_cannot_start_a_formula(analyst):
    client, send = analyst
    send([{"path": "/=1+1", "query": {"q": "=cmd|' /C calc'!A0"}, "sim_ip": "10.214.0.4",
           "sim_ua": "=HYPERLINK(1)"}])
    for row in csv.reader(io.StringIO(client.get("/api/export?format=csv").text)):
        assert not any(cell.startswith(("=", "+", "@")) for cell in row)


def test_export_caps_rows_and_repeats_per_triggered_rule(analyst, db):
    """G-15 known limits: 500 rows, one row per triggered rule."""
    client, send = analyst
    out = send([{"path": "/.env", "query": {"id": "' OR '1'='1"}, "sim_ip": "10.214.0.5", "sim_ua": "sqlmap/1.0"}])[0]
    assert len(out["triggered_rules"]) == 2
    assert client.get("/api/export").json()["count"] == 2
    for i in range(501):
        db.run("INSERT INTO requests_log (request_id, ts, src_ip, method, path) VALUES (?, ?, 'x', 'GET', '/bulk')",
               (f"bulk-{i}", i))
    assert client.get("/api/export").json()["count"] == 500


def test_export_rate_limit(analyst):
    client = analyst[0]
    codes = [client.get("/api/export").status_code for _ in range(21)]
    assert codes == [200] * 20 + [429]
    assert client.get("/api/export").json()["error"]["code"] == "RATE_LIMITED"
