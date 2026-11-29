"""The API schema is not published (G-23)."""
import pytest

from tests.d_http_probe import run_app_probe

_SCRIPT = """
out = {}
for who in ("anonymous", "admin"):
    client = TestClient(app) if who == "anonymous" else login(who)
    for url in ("/openapi.json", "/docs", "/redoc"):
        r = client.get(url)
        out[who + " " + url] = [r.status_code, r.text]
print(json.dumps(out))
"""


@pytest.fixture(scope="module")
def probe():
    return run_app_probe(_SCRIPT)


@pytest.mark.parametrize("who", ["anonymous", "admin"])
def test_openapi_returns_the_stable_404(probe, who):
    import json

    status, text = probe[f"{who} /openapi.json"]
    assert status == 404
    assert json.loads(text) == {"error": {"code": "NOT_FOUND", "message": "Not found"}}


@pytest.mark.parametrize("who", ["anonymous", "admin"])
@pytest.mark.parametrize("url", ["/openapi.json", "/docs", "/redoc"])
def test_no_schema_or_docs_are_served(probe, who, url):
    status, text = probe[f"{who} {url}"]
    assert status == 404
    assert "/api/admin" not in text and "HoneyAPI" not in text
