from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response

from app.db.repo import db_session, fetch_all, insert_audit_event
from app.security.ratelimit import rate_limit
from app.security.rbac import require_role
from app.security.redaction import redact_text

router = APIRouter(prefix="/api", tags=["export"])


@router.get("/export")
def export_telemetry(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    fp: str | None = Query(default=None),
    from_ts: float | None = Query(default=None, alias="from"),
    to_ts: float | None = Query(default=None, alias="to"),
    session: dict[str, Any] = Depends(require_role("admin", "analyst")),
    __: None = Depends(rate_limit("export", max_requests=20, window_s=60)),
) -> Response:
    clauses: list[str] = []
    params: list[Any] = []
    if fp:
        clauses.append("r.fingerprint_id = ?")
        params.append(fp)
    if from_ts is not None:
        clauses.append("r.ts >= ?")
        params.append(from_ts)
    if to_ts is not None:
        clauses.append("r.ts <= ?")
        params.append(to_ts)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"""
        SELECT r.request_id, r.ts, r.method, r.path, r.fingerprint_id,
               d.total_score, d.severity, d.recommended_action,
               rr.rule_id, rr.rule_version, rr.reason
        FROM requests_log r
        LEFT JOIN decisions d ON d.request_id = r.request_id
        LEFT JOIN rule_results rr ON rr.request_id = r.request_id AND rr.triggered = 1
        {where_sql}
        ORDER BY r.ts DESC
        LIMIT 500
    """

    with db_session() as conn:
        rows = fetch_all(conn, sql, tuple(params))
        for row in rows:
            row["path"] = redact_text(row.get("path") or "")
            row["reason"] = redact_text(row.get("reason") or "")
        insert_audit_event(
            conn,
            actor=session["username"],
            role=session["role"],
            action="EXPORT",
            target=format,
            result="success",
            detail={"count": len(rows), "fp": fp},
        )

    if format == "csv":
        buf = io.StringIO()
        fieldnames = [
            "request_id", "ts", "method", "path", "fingerprint_id",
            "total_score", "severity", "recommended_action",
            "rule_id", "rule_version", "reason",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=honeyapi_export.csv"},
        )

    return Response(
        content=json.dumps({"count": len(rows), "items": rows}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=honeyapi_export.json"},
    )
