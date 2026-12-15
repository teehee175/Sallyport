"""Shared web plumbing: DB session, auth/session handling, RBAC, CSRF, flash, audit, forms."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from sqlalchemy.orm import Session
from starlette.datastructures import FormData

from .. import __version__, db, geo, security
from .. import settings as settings_mod
from .. import validate as v
from ..db.models import AuditLog, User, UserSession, utcnow

log = logging.getLogger("sallyport.web")

HERE = Path(__file__).parent
SESSION_COOKIE = "__Host-sp_session"
PRELOGIN_COOKIE = "__Host-sp_csrf"
ROLES = ("viewer", "operator", "admin")
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}

templates = Jinja2Templates(directory=str(HERE / "templates"))
templates.env.globals["version"] = __version__
templates.env.globals["geo_attribution"] = geo.ATTRIBUTION


def _fmt_dt(value: Optional[dt.datetime], fmt: str = "%Y-%m-%d %H:%M") -> str:
    if not value:
        return "—"
    return value.astimezone().strftime(fmt)


def _ago(value) -> str:
    if not value:
        return "never"
    if isinstance(value, str):  # ISO timestamps from JSON settings and status files
        try:
            value = dt.datetime.fromisoformat(value)
        except ValueError:
            return value
    secs = (utcnow() - value).total_seconds()
    future = secs < 0
    secs = abs(secs)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs >= n:
            s = f"{int(secs // n)}{unit}"
            return f"in {s}" if future else f"{s} ago"
    return "just now"


def _bytes(n: Optional[float]) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _country(cc: Optional[str], full: bool = False) -> Markup:
    """Country code chip; no emoji flags because Windows doesn't render them.
    The full name is filled in client-side via Intl.DisplayNames."""
    if not cc or len(cc) != 2 or not cc.isalpha():
        return Markup('<span class="cc cc-none">--</span>')
    cc = cc.upper()
    chip = Markup('<span class="cc" data-cc="{0}">{0}</span>').format(cc)
    if full:
        return chip + Markup(' <span class="cc-name" data-ccname="{0}"></span>').format(cc)
    return chip


templates.env.filters["dt"] = _fmt_dt
templates.env.filters["ago"] = _ago
templates.env.filters["bytes"] = _bytes
templates.env.filters["country"] = _country
templates.env.filters["tojson_attr"] = lambda value: json.dumps(value, default=str)


class LoginRequired(Exception):
    pass


class Forbidden(Exception):
    pass


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


_settings_cache: Dict[str, Any] = {"ts": 0.0, "values": {}}


def cached_settings(force: bool = False) -> Dict[str, Any]:
    if force or time.time() - _settings_cache["ts"] > 10:
        with db.scope() as s:
            _settings_cache["values"] = settings_mod.get_all(s)
        _settings_cache["ts"] = time.time()
    return _settings_cache["values"]


def invalidate_settings() -> None:
    _settings_cache["ts"] = 0.0


def client_ip(request: Request) -> str:
    # Trusted because the proxy-secret gate only admits nginx (not with SALLYPORT_WEB_TRUST_DIRECT=1).
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "")
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return "0.0.0.0"


def get_db(request: Request) -> Session:
    return request.state.db


class Ctx:
    """Per-request auth context."""

    def __init__(self, request: Request, user: Optional[User], sess: Optional[UserSession]):
        self.request = request
        self.user = user
        self.session = sess

    @property
    def role(self) -> str:
        return self.user.role if self.user else ""

    def can(self, role: str) -> bool:
        return bool(self.user) and ROLE_RANK.get(self.user.role, -1) >= ROLE_RANK[role]

    @property
    def csrf(self) -> str:
        return self.session.csrf_token if self.session else ""


def load_session(request: Request) -> Ctx:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return Ctx(request, None, None)
    s: Session = request.state.db
    sess = s.get(UserSession, security.sha256(token))
    if sess is None:
        return Ctx(request, None, None)
    st = cached_settings()
    now = utcnow()
    idle = dt.timedelta(minutes=int(st.get("security.idle_minutes") or 60))
    if sess.expires_at < now or sess.last_seen_at + idle < now or sess.user.disabled:
        s.delete(sess)
        s.commit()
        return Ctx(request, None, None)
    if (now - sess.last_seen_at).total_seconds() > 60:
        sess.last_seen_at = now
        s.commit()
    return Ctx(request, sess.user, sess)


def require(request: Request, role: str = "viewer", stage: str = "full") -> Ctx:
    """stage: "full" for normal pages, "account" once MFA passed (forced password change or MFA
    enrolment may be pending), "mfa" once the password is verified but the second factor is not."""
    ctx: Ctx = request.state.ctx
    if ctx.user is None:
        raise LoginRequired()
    if not ctx.session.mfa_passed:
        if stage == "mfa":
            return ctx
        raise Redirect("/login/mfa")
    if stage == "full":
        if ctx.user.must_change_password:
            raise Redirect("/account/password")
        if cached_settings().get("security.require_mfa") and not ctx.user.totp_enabled:
            raise Redirect("/account/mfa")
    if not ctx.can(role):
        raise Forbidden()
    return ctx


async def form(request: Request) -> "Form":
    data = await request.form()
    f = Form(data)
    ctx: Ctx = request.state.ctx
    token = f.str("_csrf")
    if not ctx.session or not token or not security.consteq(token, ctx.session.csrf_token):
        raise Forbidden()
    return f


class Form:
    def __init__(self, data: FormData):
        self.data = data

    def str(self, key: str, default: str = "") -> str:
        val = self.data.get(key)
        return default if val is None else str(val).strip()

    def raw(self, key: str, default: str = "") -> str:
        val = self.data.get(key)
        return default if val is None else str(val)

    def bool(self, key: str) -> bool:
        return self.data.get(key) in ("1", "on", "true", "yes")

    def int(self, key: str, default: Optional[int] = None, lo: int = -(2 ** 31), hi: int = 2 ** 31 - 1,
            what: Optional[str] = None) -> Optional[int]:
        raw = self.str(key)
        if raw == "":
            return default
        return v.int_range(raw, lo, hi, what or key)

    def list(self, key: str) -> List[str]:
        return [str(x).strip() for x in self.data.getlist(key)]

    def ns(self, **extra) -> SimpleNamespace:
        d = {k: self.data.get(k) for k in self.data.keys()}
        d.update(extra)
        return SimpleNamespace(**d)


def flash(request: Request, message: str, kind: str = "info") -> None:
    ctx: Ctx = request.state.ctx
    if not ctx.session:
        return
    data = dict(ctx.session.data or {})
    data.setdefault("flash", []).append({"kind": kind, "msg": message})
    ctx.session.data = data


def audit(request: Request, action: str, target: str = "", detail: Optional[dict] = None) -> None:
    ctx: Ctx = request.state.ctx
    request.state.db.add(AuditLog(
        user_id=ctx.user.id if ctx.user else None,
        username=ctx.user.username if ctx.user else None,
        ip=client_ip(request), action=action, target=(target or "")[:128], detail=detail or {},
    ))


def changed(request: Request) -> None:
    """Mark the nginx configuration as having pending changes."""
    settings_mod.bump_generation(request.state.db)


def pending_changes() -> bool:
    st = cached_settings(force=True)
    return int(st.get("config.generation") or 0) != int(st.get("config.applied_generation") or 0)


def render(request: Request, template: str, status_code: int = 200, **context) -> HTMLResponse:
    ctx: Ctx = request.state.ctx
    flashes: List[dict] = []
    if ctx.session and (ctx.session.data or {}).get("flash"):
        data = dict(ctx.session.data)
        flashes = data.pop("flash", [])
        ctx.session.data = data
        request.state.db.commit()
    st = cached_settings()
    form_obj = context.get("form")

    def fv(name: str, default: Any = "") -> str:
        """Submitted value when re-rendering after an error, else the default."""
        if form_obj is not None:
            return form_obj.raw(name)
        if default is None:
            return ""
        if isinstance(default, (list, tuple)):
            return "\n".join(str(x) for x in default)
        if isinstance(default, dict):
            return "\n".join(f"{k}: {val}" for k, val in default.items())
        return str(default)

    def fc(name: str, default: Any = False) -> bool:
        if form_obj is not None:
            return form_obj.bool(name)
        return bool(default)

    base = {
        "request": request,
        "fv": fv,
        "fc": fc,
        "ctx": ctx,
        "user": ctx.user,
        "csrf": ctx.csrf,
        "flashes": flashes,
        "pending": int(st.get("config.generation") or 0) != int(st.get("config.applied_generation") or 0),
        "path": request.url.path,
        "now": utcnow(),
    }
    base.update(context)
    return templates.TemplateResponse(request, template, base, status_code=status_code)


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def json_safe(value: Any) -> Any:
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(value)
    return value
