from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response

from app.config import MAX_BODY_BYTES
from app.db.repo import db_session, execute, fetch_all, fetch_one
from app.engine.synthetic import generate_synthetic_record
from app.pipeline import process_request

router = APIRouter(tags=["decoys"])

ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

# FR-2: JSON decoys that carry one token record, and the field it is served in.
TOKEN_FIELDS = {
    "decoy-wp-login-get": "nonce",
    "decoy-wp-login-post": "request_token",
    "decoy-admin": "session",
    "decoy-api-login": "request_token",
}
USER_DECOY = "decoy-users-id"
LISTED_USER_IDS = ("1", "2", "3")
# Other ids get the plain template, so odd input cannot create records.
_USER_ID_RE = re.compile(r"[1-9][0-9]{0,5}")


def _synthetic_record(conn, decoy_id: str, kind: str, item_id: str = "") -> dict[str, Any]:
    """The tagged record for (decoy, id, kind), stored the first time it is served."""
    record_id = f"{decoy_id}:{item_id}:{kind}"
    select = "SELECT payload_json FROM synthetic_records WHERE id = ?"
    # A further attempt is only needed if another record already holds the tripwire tag.
    for attempt in range(8):
        row = fetch_one(conn, select, (record_id,))
        if row is not None:
            return json.loads(row["payload_json"])
        digest = hashlib.sha256(f"{record_id}:{attempt}".encode("utf-8")).digest()
        record = generate_synthetic_record(kind, int.from_bytes(digest[:8], "big"))
        if kind == "user":
            record["id"] = int(item_id)
        execute(
            conn,
            "INSERT OR IGNORE INTO synthetic_records (id, kind, payload_json, tripwire_tag, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (record_id, kind, json.dumps(record), record["tripwire_tag"], time.time()),
        )
    row = fetch_one(conn, select, (record_id,))
    if row is None:
        raise RuntimeError("could not store a synthetic record")
    return json.loads(row["payload_json"])


def _decoy_content(conn, decoy: dict[str, Any], path: str) -> str:
    """The decoy's template with synthetic records added; other decoys are unchanged."""
    decoy_id, template = decoy["id"], decoy["response_template"]

    if decoy_id in ("decoy-env", "decoy-backup"):
        credential = _synthetic_record(conn, decoy_id, "credential")
        if decoy_id == "decoy-backup":
            extra = json.dumps(credential) + "\n"
        else:
            token = _synthetic_record(conn, decoy_id, "token")
            extra = (f"DB_USER={credential['username']}\n"
                     f"DB_PASSWORD={credential['password']}\n"
                     f"DB_SERVICE_HOST={credential['host']}\n"
                     f"API_TOKEN={token['token']}\n")
        return template + ("" if template.endswith("\n") else "\n") + extra

    if decoy_id in TOKEN_FIELDS:
        field, value = TOKEN_FIELDS[decoy_id], _synthetic_record(conn, decoy_id, "token")
    elif decoy_id == "decoy-users-list":
        # Same records as /api/v1/users/{id}, so the list and the detail agree.
        field = "users"
        value = [_synthetic_record(conn, USER_DECOY, "user", i) for i in LISTED_USER_IDS]
    elif decoy_id == USER_DECOY and _USER_ID_RE.fullmatch(path.rsplit("/", 1)[-1]):
        field, value = "user", _synthetic_record(conn, USER_DECOY, "user", path.rsplit("/", 1)[-1])
    else:
        return template
    return json.dumps({**json.loads(template), field: value})


def _match_decoy(method: str, path: str, decoys: list[dict[str, Any]]) -> dict[str, Any] | None:
    for decoy in decoys:
        if not decoy["enabled"] or decoy["method"].upper() != method:
            continue
        pattern = decoy["path_pattern"]
        if pattern == path:
            return decoy
        if "{id}" in pattern:
            regex = "^" + re.escape(pattern).replace(r"\{id\}", r"[^/]+") + "$"
            if re.match(regex, path):
                return decoy
    return None


async def _handle_decoy(request: Request) -> Response:
    method = request.method.upper()
    if method not in ALLOWED_METHODS:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "VALIDATION_FAILED", "message": "Unsupported HTTP method"}},
        )

    path = request.url.path
    if len(path) > 2048:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "VALIDATION_FAILED", "message": "Path too long"}},
        )

    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_BYTES:
        raise HTTPException(
            status_code=413,
            detail={"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds limit"}},
        )

    with db_session() as conn:
        decoys = fetch_all(conn, "SELECT id, method, path_pattern, response_template, status_code, enabled FROM decoy_endpoints")

    matched = _match_decoy(method, path, decoys)
    if matched is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": "Not found"}},
        )

    src_ip = request.headers.get("x-sim-ip") or (request.client.host if request.client else "127.0.0.1")
    headers = [(k, v) for k, v in request.headers.items()]
    query = dict(request.query_params)
    body_text = body_bytes.decode("utf-8", errors="replace")

    process_request(
        src_ip=src_ip,
        method=method,
        path=path,
        query=query,
        headers=headers,
        body_text=body_text,
        decoy_id=matched["id"],
    )

    # After the pipeline, so a request that fails leaves no record behind.
    with db_session() as conn:
        content = _decoy_content(conn, matched, path)

    content_type = "application/json" if matched["response_template"].lstrip().startswith("{") else "text/plain"
    return Response(
        content=content,
        status_code=matched["status_code"],
        media_type=content_type,
    )


@router.api_route("/wp-login.php", methods=["GET", "POST"])
@router.api_route("/admin", methods=["GET"])
@router.api_route("/.env", methods=["GET"])
@router.api_route("/api/v1/users", methods=["GET"])
@router.api_route("/api/v1/users/{item_id}", methods=["GET"])
@router.api_route("/api/v1/login", methods=["POST"])
@router.api_route("/backup.zip", methods=["GET"])
async def decoy_endpoint(request: Request) -> Response:
    return await _handle_decoy(request)
