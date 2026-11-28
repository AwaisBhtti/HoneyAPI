"""Request pipeline: normalize -> fingerprint -> rules -> decide -> store -> alert.

Role A owns this file; Role B's pure engine (app/engine/*) supplies every stage.
The engine never touches the database: this module loads context from SQLite,
calls the engine, and stores the results.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from app.db.repo import db_session, execute, fetch_all, fetch_one, insert_audit_event
from app.engine.alerts import DEFAULT_ALERT_CONFIG, maybe_alert
from app.engine.fingerprint import compute_fingerprint
from app.engine.models import Alert, NormalizedRequest, RawRequest, ValidationError
from app.engine.normalize import normalize_request
from app.engine.rules import DEFAULT_CONFIG, evaluate_rules
from app.engine.scoring import decide

HISTORY_WINDOW_S = 120   # how far back recent requests are loaded (rules use <= 60 s)
HISTORY_MAX_ROWS = 500


def _load_rule_config(conn) -> dict[str, dict[str, Any]]:
    cfg = {k: dict(v) for k, v in DEFAULT_CONFIG.items()}
    for row in fetch_all(conn, "SELECT rule_id, enabled, threshold, window_s, version FROM rule_config"):
        cfg[row["rule_id"]] = {
            "enabled": bool(row["enabled"]),
            "threshold": float(row["threshold"]),
            "window_s": int(row["window_s"]),
            "version": str(row["version"]),
        }
    return cfg


def _load_recent(conn, src_ip: str, now: float) -> list[NormalizedRequest]:
    rows = fetch_all(
        conn,
        """
        SELECT request_id, ts, src_ip, method, path, query_json, headers_json, ua,
               body_excerpt, body_len, decoy_id
        FROM requests_log
        WHERE src_ip = ? AND ts >= ?
        ORDER BY ts DESC LIMIT ?
        """,
        (src_ip, now - HISTORY_WINDOW_S, HISTORY_MAX_ROWS),
    )
    recent = []
    for r in reversed(rows):
        recent.append(NormalizedRequest(
            request_id=r["request_id"], ts=r["ts"], src_ip=r["src_ip"], method=r["method"],
            path=r["path"], query=json.loads(r["query_json"] or "{}"),
            headers=[tuple(h) for h in json.loads(r["headers_json"] or "[]")],
            user_agent=r["ua"], body_excerpt=r["body_excerpt"], body_len=r["body_len"],
            decoy_id=r["decoy_id"], raw_path=r["path"],
        ))
    return recent


def _load_existing_alerts(conn, fingerprint_id: str, now: float) -> list[Alert]:
    rows = fetch_all(
        conn,
        "SELECT fingerprint_id, rule_id, severity, evidence_ids_json, recommended_action, created_at "
        "FROM alerts WHERE fingerprint_id = ? AND created_at >= ?",
        (fingerprint_id, now - DEFAULT_ALERT_CONFIG["rate_window_s"]),
    )
    return [Alert(r["fingerprint_id"], r["rule_id"], r["severity"],
                  json.loads(r["evidence_ids_json"] or "[]"), r["recommended_action"], r["created_at"])
            for r in rows]


def process_request(
    *,
    src_ip: str,
    method: str,
    path: str,
    query: dict[str, str],
    headers: list[tuple[str, str]],
    body_text: str,
    decoy_id: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run the pipeline for one request and store every stage's result."""
    try:
        norm = normalize_request(RawRequest(
            src_ip=src_ip, method=method, path=path, query=query,
            headers=headers, body_text=body_text, decoy_id=decoy_id,
        ))
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "VALIDATION_FAILED", "message": str(exc)}},
        )

    session = db_session(db_path) if db_path is not None else db_session()
    with session as conn:
        cfg = _load_rule_config(conn)
        recent = _load_recent(conn, norm.src_ip, norm.ts)

        fp = compute_fingerprint(norm, recent)
        results = evaluate_rules(norm, fp, recent, cfg)
        decision = decide(norm, fp, results)
        alert = maybe_alert(decision, _load_existing_alerts(conn, fp.fingerprint_id, norm.ts), now=norm.ts)

        if fetch_one(conn, "SELECT 1 AS x FROM fingerprints WHERE fingerprint_id = ?", (fp.fingerprint_id,)) is None:
            execute(
                conn,
                "INSERT INTO fingerprints (fingerprint_id, version, components_json, first_seen, last_seen, request_count) "
                "VALUES (?, ?, ?, ?, ?, 1)",
                (fp.fingerprint_id, fp.version, json.dumps(fp.components), norm.ts, norm.ts),
            )
        else:
            execute(
                conn,
                "UPDATE fingerprints SET last_seen = ?, components_json = ?, request_count = request_count + 1 "
                "WHERE fingerprint_id = ?",
                (norm.ts, json.dumps(fp.components), fp.fingerprint_id),
            )

        execute(
            conn,
            """
            INSERT INTO requests_log (
                request_id, ts, src_ip, method, path, query_json, headers_json,
                ua, body_excerpt, body_len, decoy_id, fingerprint_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                norm.request_id, norm.ts, norm.src_ip, norm.method, norm.path,
                json.dumps(norm.query), json.dumps(norm.headers), norm.user_agent,
                norm.body_excerpt, norm.body_len, norm.decoy_id, fp.fingerprint_id,
            ),
        )

        for r in results:
            execute(
                conn,
                """
                INSERT INTO rule_results (id, request_id, fingerprint_id, rule_id, rule_version,
                                          triggered, score, threshold, reason, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), norm.request_id, fp.fingerprint_id, r.rule_id, r.rule_version,
                 int(r.triggered), r.score, r.threshold, r.reason, json.dumps(r.evidence)),
            )

        execute(
            conn,
            "INSERT INTO decisions (request_id, total_score, severity, confidence, recommended_action) "
            "VALUES (?, ?, ?, ?, ?)",
            (norm.request_id, decision.total_score, decision.severity, decision.confidence,
             decision.recommended_action),
        )

        alert_id = None
        if alert is not None:
            alert_id = str(uuid.uuid4())
            execute(
                conn,
                "INSERT INTO alerts (id, fingerprint_id, rule_id, severity, evidence_ids_json, "
                "recommended_action, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'open', ?)",
                (alert_id, alert.fingerprint_id, alert.rule_id, alert.severity,
                 json.dumps(alert.evidence_ids), alert.recommended_action, alert.created_at),
            )
            insert_audit_event(
                conn, actor="system", role="system", action="ALERT_RAISED",
                target=fp.fingerprint_id, result="success",
                detail={"alert_id": alert_id, "rule_id": alert.rule_id, "severity": alert.severity},
                request_id=norm.request_id,
            )

    return {
        "request_id": norm.request_id,
        "fingerprint_id": fp.fingerprint_id,
        "severity": decision.severity,
        "total_score": decision.total_score,
        "triggered_rules": [r.rule_id for r in results if r.triggered],
        "alert_id": alert_id,
    }