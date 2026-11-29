"""End-to-end decision latency, including SQLite (Role D).

Run from the project root:   python tools/measure_latency.py

Unlike tools/evaluate.py (engine only), this times app.pipeline.process_request
on a temporary database: rule-config and history reads, redaction,
fingerprinting, rules, scoring, alerting and all inserts with their commit. It
also times a decoy request through the web stack in process (no network). A
temporary database is used and deleted; honeyapi.db is never touched.
"""
from __future__ import annotations

import json
import math
import os
import platform
import secrets
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FILES = ["normal.jsonl", "t1_scanner.jsonl", "t2_credstuff.jsonl", "t3_enum.jsonl",
         "t4_injection.jsonl", "t5_ratespike.jsonl", "t6_privacy.jsonl"]
ROUNDS = 10
BUSY_REQUESTS = 600  # more than the 500-row history limit in app/pipeline.py
DECOY_REQUESTS = 200


def stats(samples_ms: list[float]) -> dict:
    ordered = sorted(samples_ms)
    return {
        "samples": len(ordered),
        "mean_ms": round(sum(ordered) / len(ordered), 3),
        "p95_ms": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 3),
        "max_ms": round(ordered[-1], 3),
    }


def timed(fn) -> float:
    start = time.perf_counter()
    fn()
    return (time.perf_counter() - start) * 1000.0


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["HONEYAPI_DB_PATH"] = str(Path(tmp) / "http.db")
        for role in ("ADMIN", "ANALYST", "VIEWER"):
            os.environ[f"HONEYAPI_{role}_PASSWORD"] = secrets.token_urlsafe(16)

        from app.db.seed import seed_db
        from app.pipeline import process_request
        from tools.evaluate import to_raw

        def run(item: dict, db: Path) -> float:
            raw = to_raw(item)
            return timed(lambda: process_request(
                src_ip=raw.src_ip, method=raw.method, path=raw.path, query=raw.query,
                headers=raw.headers, body_text=raw.body_text, db_path=db))

        lines = [json.loads(x) for name in FILES
                 for x in (ROOT / "fixtures" / name).read_text(encoding="utf-8").splitlines()]
        fixtures: list[float] = []
        for n in range(ROUNDS):
            db = Path(tmp) / f"round{n}.db"
            seed_db(db)
            fixtures += [run(item, db) for item in lines]

        busy_db = Path(tmp) / "busy.db"
        seed_db(busy_db)
        busy = [run({"path": f"/item/{i}", "sim_ip": "10.9.9.9"}, busy_db) for i in range(BUSY_REQUESTS)]

        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        decoy = [timed(lambda: client.get("/admin", headers={"X-Sim-IP": f"10.8.{i % 250}.1"}))
                 for i in range(DECOY_REQUESTS)]

        report = {
            "environment": {"python": platform.python_version(), "system": platform.platform()},
            "pipeline_fixtures": {"rounds": ROUNDS, **stats(fixtures)},
            "pipeline_busy_actor_last_100": {"history_rows": BUSY_REQUESTS, **stats(busy[-100:])},
            "http_decoy_in_process": stats(decoy),
        }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
