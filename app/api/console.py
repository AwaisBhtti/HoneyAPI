from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Cookie, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.api.auth import SESSION_COOKIE_NAME, get_current_session
from app.security.rbac import require_role

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["console"])


def _optional_session(request: Request, session_id: str | None) -> dict[str, Any] | None:
    if not session_id:
        return None
    try:
        return get_current_session(request, session_id=session_id)
    except Exception:
        return None


@router.get("/", response_class=HTMLResponse)
def root(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    target = "/console/dashboard" if user else "/console/login"
    return RedirectResponse(url=target, status_code=302)


@router.get("/console/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if user:
        return RedirectResponse(url="/console/dashboard", status_code=302)
    return templates.TemplateResponse(request, "login.html", {"user": None})


@router.get("/console/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    return templates.TemplateResponse(request, "dashboard.html", {"user": user})


@router.get("/console/requests/{request_id}", response_class=HTMLResponse)
def request_detail_page(
    request_id: str,
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    return templates.TemplateResponse(request, "request_detail.html", {"user": user, "request_id": request_id})


@router.get("/console/fingerprints/{fingerprint_id}/timeline", response_class=HTMLResponse)
def timeline_page(
    fingerprint_id: str,
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    return templates.TemplateResponse(request, "timeline.html", {"user": user, "fingerprint_id": fingerprint_id})


@router.get("/console/alerts", response_class=HTMLResponse)
def alerts_page(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    if user["role"] not in ("admin", "analyst", "viewer"):
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "FORBIDDEN", "message": "Analyst or admin role required"}},
        )
    return templates.TemplateResponse(request, "alerts.html", {"user": user})


@router.get("/console/replay", response_class=HTMLResponse)
def replay_page(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    if user["role"] not in ("admin", "analyst"):
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "FORBIDDEN", "message": "Analyst or admin role required"}},
        )
    return templates.TemplateResponse(request, "replay.html", {"user": user})


@router.get("/console/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    session_id: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    user = _optional_session(request, session_id)
    if not user:
        return RedirectResponse(url="/console/login", status_code=302)
    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "FORBIDDEN", "message": "Admin role required"}},
        )
    return templates.TemplateResponse(request, "admin.html", {"user": user})
