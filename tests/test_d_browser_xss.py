"""Stored XSS check in a real browser (D6).

Starts the app on localhost, stores attack strings through replay, opens the
console pages in headless Edge or Chrome over the DevTools protocol and checks
that no injected script ran. Skipped when no browser is installed; the static
checks in test_d_security.py still run.
"""
import itertools
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from tests.test_d_tfinal import Server, _free_port

CANDIDATES = [
    os.environ.get("HONEYAPI_TEST_BROWSER", ""),
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    shutil.which("google-chrome") or "", shutil.which("chromium") or "", shutil.which("chromium-browser") or "",
]
BROWSER = next((c for c in CANDIDATES if c and Path(c).is_file()), None)
pytestmark = pytest.mark.skipif(BROWSER is None, reason="no Chromium-based browser installed")

PAYLOADS = [
    "<img src=x onerror=\"window.__xss=1\">",
    "<script>window.__xss=1</script>",
    "\"><svg onload=window.__xss=1>",
    "' onmouseover='window.__xss=1",
]


class Tab:
    """Minimal DevTools protocol client for one page."""

    def __init__(self, socket):
        self.socket, self.ids, self.dialogs = socket, itertools.count(1), []

    def call(self, method, **params):
        message_id = next(self.ids)
        self.socket.send(json.dumps({"id": message_id, "method": method, "params": params}))
        while True:
            message = json.loads(self.socket.recv(timeout=20))
            if message.get("method") == "Page.javascriptDialogOpening":
                self.dialogs.append(message["params"]["message"])
                self.socket.send(json.dumps({"id": next(self.ids), "method": "Page.handleJavaScriptDialog",
                                             "params": {"accept": False}}))
            if message.get("id") == message_id:
                assert "error" not in message, message
                return message["result"]

    def js(self, expression):
        return self.call("Runtime.evaluate", expression=expression, returnByValue=True)["result"].get("value")

    def open(self, url, ready):
        self.call("Page.navigate", url=url)
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.js(f"document.readyState === 'complete' && !!({ready})"):
                time.sleep(0.5)  # let any injected handler fire
                return
            time.sleep(0.2)
        raise AssertionError(f"page did not render: {url}")


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("xss")
    env = dict(os.environ, HONEYAPI_DB_PATH=str(tmp / "xss.db"))
    with Server(env, _free_port()) as server, httpx.Client(base_url=server.url) as client:
        password = env["HONEYAPI_ADMIN_PASSWORD"]
        login = client.post("/console/login", json={"username": "admin", "password": password})
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}
        lines = [{"path": "/" + p, "sim_ip": p, "sim_ua": p, "query": {"q": p}, "body": p} for p in PAYLOADS]
        content = "\n".join(json.dumps(x) for x in lines).encode()
        replayed = client.post("/api/replay", headers=headers,
                               files={"file": (PAYLOADS[0] + ".jsonl", content, "text/plain")})
        assert replayed.status_code == 200, replayed.text
        for payload in PAYLOADS:  # attacker-chosen username in the audit log
            client.post("/console/login", json={"username": payload, "password": "x"})
        yield server.url, client.cookies["honeyapi_session"], replayed.json()["results"]


@pytest.fixture(scope="module")
def tab(tmp_path_factory):
    from websockets.sync.client import connect  # installed with uvicorn[standard]

    profile = tmp_path_factory.mktemp("profile")
    process = subprocess.Popen(
        [BROWSER, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
         "--remote-debugging-port=0", f"--user-data-dir={profile}",
         # Chart.js comes from a CDN; tests stay on localhost.
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        port_file, deadline = profile / "DevToolsActivePort", time.time() + 30
        while not (port_file.is_file() and port_file.read_text().strip()):
            assert time.time() < deadline and process.poll() is None, "browser did not start"
            time.sleep(0.2)
        port = port_file.read_text().splitlines()[0]
        pages = httpx.get(f"http://127.0.0.1:{port}/json", timeout=10).json()
        target = next(p for p in pages if p["type"] == "page")
        with connect(target["webSocketDebuggerUrl"], max_size=None, proxy=None) as socket:
            page = Tab(socket)
            page.call("Page.enable")
            page.call("Network.enable")
            yield page
    finally:
        process.terminate()
        process.wait(timeout=20)


def _check(tab):
    assert tab.js("window.__xss") is None
    assert tab.dialogs == []
    assert tab.js("document.querySelectorAll('main img, main svg, main script:not(:last-of-type)').length") == 0


def test_the_browser_check_can_detect_script_execution(tab):
    tab.call("Page.navigate", url="data:text/html,<main><img src=x onerror='window.__xss=1'></main>")
    time.sleep(1)
    assert tab.js("window.__xss") == 1


@pytest.mark.parametrize("path,ready,shows_payload", [
    ("/console/dashboard", "!document.querySelector('#requests-tbody').textContent.includes('Loading')", True),
    ("/console/alerts", "!document.querySelector('#alerts-tbody').textContent.includes('Loading')", False),
    ("/console/admin", "!document.querySelector('#audit-tbody').textContent.includes('Loading')", True),
    ("/console/requests/{request}", "!document.querySelector('#detail-root').textContent.includes('Loading')", True),
    ("/console/fingerprints/{fingerprint}/timeline",
     "!document.querySelector('#timeline-root').textContent.includes('Loading')", True),
])
def test_console_page_runs_no_injected_script(site, tab, path, ready, shows_payload):
    url, session, results = site
    tab.call("Network.setCookie", name="honeyapi_session", value=session, url=url)
    for result in results:
        tab.open(url + path.format(request=result["request_id"], fingerprint=result["fingerprint_id"]), ready)
        _check(tab)
        if shows_payload:  # the attack string is on screen as text, so the page did render it
            text = tab.js("document.querySelector('main').textContent")
            assert "window.__xss" in text
        if "{" not in path:
            break
