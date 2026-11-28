from pathlib import Path
from typing import Any

from fastapi import APIRouter, Cookie, Request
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
