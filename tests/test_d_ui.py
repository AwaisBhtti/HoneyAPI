"""Console HTML shells (D4). Pages are Jinja templates that fetch data from /api."""
import re
from pathlib import Path
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "app" / "templates"
PAGES = ["/console/dashboard", "/console/requests/abc", "/console/fingerprints/fp-abc/timeline",
         "/console/alerts", "/console/replay", "/console/admin"]


def _template(name):
    return (TEMPLATES / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("page", PAGES)
def test_page_redirects_without_session(anon, page):
    response = anon.get(page)
    assert response.status_code == 302 and response.headers["location"] == "/console/login"


@pytest.mark.parametrize("page", PAGES)
def test_page_loads_with_session_and_carries_csrf_meta(login, page):
    client, csrf = login("admin")
    response = client.get(page)
    assert response.status_code == 200
    assert f'<meta name="csrf-token" content="{csrf}">' in response.text


def test_root_and_login_redirects(anon, login):
    assert anon.get("/").headers["location"] == "/console/login"
    assert anon.get("/console/login").status_code == 200
    assert "csrf-token\" content" not in anon.get("/console/login").text
    client, _ = login("viewer")
    assert client.get("/").headers["location"] == "/console/dashboard"
    assert client.get("/console/login").headers["location"] == "/console/dashboard"


@pytest.mark.parametrize("role,links", [
    ("admin", {"dashboard", "alerts", "replay", "admin"}),
    ("analyst", {"dashboard", "alerts", "replay"}),
    ("viewer", {"dashboard", "alerts"}),
])
def test_navigation_follows_role(login, role, links):
    page = login(role)[0].get("/console/dashboard").text
    nav = page.split('<nav', 1)[1].split("</nav>", 1)[0]
    assert set(re.findall(r'href="/console/(\w+)"', nav)) == links


def test_viewer_dashboard_has_no_request_table_or_export(login):
    page = login("viewer")[0].get("/console/dashboard").text
    assert "Viewer Summary" in page
    assert "requests-tbody\">" not in page and "Export JSON" not in page


def test_alert_page_offers_no_ack_to_viewer(login):
    assert "const canAck = false;" in login("viewer")[0].get("/console/alerts").text
    assert "const canAck = true;" in login("analyst")[0].get("/console/alerts").text


@pytest.mark.xfail(strict=True, reason="G-07 HTML pages require a session but not a role")
@pytest.mark.parametrize("page", ["/console/admin", "/console/replay"])
def test_viewer_cannot_open_privileged_pages(login, page):
    assert login("viewer")[0].get(page).status_code == 403


@pytest.mark.parametrize("page", ["/console/fingerprints/{}/timeline", "/console/requests/{}"])
@pytest.mark.parametrize("payload", ['"><img src=x onerror=alert(1)>', "';alert(1);--", "<script>x"])
def test_ids_in_page_urls_are_escaped(login, page, payload):
    response = login("analyst")[0].get(page.format(quote(payload, safe="")))
    assert response.status_code == 200
    assert payload not in response.text
    assert "<img src=x" not in response.text and "<script>x" not in response.text


def test_username_is_escaped_in_navigation(login, post_csrf):
    admin, csrf = login("admin")
    name = "<img src=x onerror=1>"
    post_csrf(admin, csrf, "/api/admin/users",
              json={"username": name, "password": "Markup-Pass-123", "role": "viewer"})
    page = login(name, "Markup-Pass-123")[0].get("/console/dashboard").text
    assert name not in page and "&lt;img src=x" in page


@pytest.mark.parametrize("name", sorted(p.name for p in TEMPLATES.glob("*.html")))
def test_templates_do_not_disable_autoescaping(name):
    source = _template(name)
    assert not re.search(r"\|\s*safe\b|autoescape\s+false", source)


@pytest.mark.xfail(strict=True, reason="G-08 Chart.js is loaded from a CDN without integrity and is not vendored")
def test_scripts_are_local_or_integrity_checked():
    tags = re.findall(r"<script[^>]*\bsrc=[^>]*>", _template("base.html"))
    assert all('src="/static/' in tag or "integrity=" in tag for tag in tags)


@pytest.mark.xfail(strict=True, reason="G-10 dashboard has no requests-over-time chart")
def test_dashboard_has_time_chart():
    assert re.search(r"type:\s*\"line\"|timeChart", _template("dashboard.html"))


@pytest.mark.xfail(strict=True, reason="G-10 dashboard has no date filter")
def test_dashboard_has_date_filter():
    assert re.search(r'type="(date|datetime-local)"', _template("dashboard.html"))


@pytest.mark.xfail(strict=True, reason="G-10 no user list or delete in the admin page")
def test_admin_page_can_delete_users():
    assert 'method: "DELETE"' in _template("admin.html")


@pytest.mark.xfail(strict=True, reason="G-10 audit viewer loads page 1 only")
def test_admin_audit_viewer_pages():
    assert "/api/admin/audit?" in _template("admin.html")


@pytest.mark.xfail(strict=True, reason="G-18 esc() output is placed in an inline event handler and does not escape quotes")
def test_no_escaped_values_inside_inline_handlers():
    for path in TEMPLATES.glob("*.html"):
        assert not re.search(r"\bon\w+=\"[^\"]*\$\{", path.read_text(encoding="utf-8")), path.name


@pytest.mark.xfail(strict=True, reason="G-11 no screenshots in the repository")
def test_screenshots_exist():
    assert list((ROOT / "docs" / "screens").glob("*.png"))
