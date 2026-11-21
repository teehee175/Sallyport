from __future__ import annotations

import datetime as dt
import os

import pyotp
from fastapi import APIRouter, Request
from sqlalchemy import func, select

from ... import security
from ...db.models import User, UserSession, utcnow
from .. import core

router = APIRouter()


def _set_cookie(resp, name: str, value: str, max_age: int) -> None:
    resp.set_cookie(name, value, max_age=max_age, path="/", secure=True, httponly=True, samesite="strict")


def totp_for(user: User) -> pyotp.TOTP:
    secret = security.decrypt(os.environ["SALLYPORT_SECRET_KEY"], user.totp_secret_enc or "")
    return pyotp.TOTP(secret)


@router.get("/login")
def login_page(request: Request):
    ctx: core.Ctx = request.state.ctx
    if ctx.user and ctx.session.mfa_passed:
        return core.redirect("/")
    token = security.token(24)
    resp = core.render(request, "login.html", prelogin=token, error=None)
    _set_cookie(resp, core.PRELOGIN_COOKIE, token, 1800)
    return resp


def _login_error(request: Request, message: str, username: str = ""):
    token = security.token(24)
    resp = core.render(request, "login.html", status_code=401, prelogin=token, error=message, username=username)
    _set_cookie(resp, core.PRELOGIN_COOKIE, token, 1800)
    return resp


@router.post("/login")
async def login(request: Request):
    data = await request.form()
    cookie = request.cookies.get(core.PRELOGIN_COOKIE, "")
    token = str(data.get("_csrf") or "")
    if not cookie or not token or not security.consteq(cookie, token):
        return _login_error(request, "Your login form expired. Please try again.")
    username = str(data.get("username") or "").strip().lower()[:64]
    password = str(data.get("password") or "")
    s = request.state.db
    st = core.cached_settings()
    now = utcnow()
    user = s.execute(select(User).where(func.lower(User.username) == username)).scalar_one_or_none()
    ok = security.verify_password(user.password_hash if user else None, password)
    ip = core.client_ip(request)
    if user and user.locked_until and user.locked_until > now:
        core.audit(request, "login.locked", username)
        return _login_error(request, "Too many failed attempts. Try again later.", username)
    if not ok or user is None or user.disabled:
        if user is not None:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= int(st.get("security.login_max_attempts") or 5):
                user.locked_until = now + dt.timedelta(minutes=int(st.get("security.lockout_minutes") or 15))
                user.failed_logins = 0
                core.audit(request, "user.locked", username, {"ip": ip})
        request.state.ctx.user = None
        s.add(core.AuditLog(username=username or None, ip=ip, action="login.failed", target=username))
        return _login_error(request, "Invalid username or password.", username)

    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip
    if security.needs_rehash(user.password_hash):
        user.password_hash = security.hash_password(password)
    raw = security.token(32)
    sess = UserSession(
        id=security.sha256(raw),
        user_id=user.id,
        csrf_token=security.token(32),
        mfa_passed=not user.totp_enabled,
        data={},
        ip=ip,
        user_agent=(request.headers.get("user-agent") or "")[:512],
        created_at=now,
        last_seen_at=now,
        expires_at=now + dt.timedelta(hours=int(st.get("security.session_hours") or 12)),
    )
    s.add(sess)
    request.state.ctx = core.Ctx(request, user, sess)
    core.audit(request, "login.ok", user.username)
    resp = core.redirect("/login/mfa" if user.totp_enabled else "/")
    _set_cookie(resp, core.SESSION_COOKIE, raw, int(st.get("security.session_hours") or 12) * 3600)
    resp.delete_cookie(core.PRELOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return resp


@router.get("/login/mfa")
def mfa_page(request: Request):
    ctx = core.require(request, stage="mfa")
    if ctx.session.mfa_passed:
        return core.redirect("/")
    return core.render(request, "login_mfa.html", error=None)


@router.post("/login/mfa")
async def mfa_submit(request: Request):
    ctx = core.require(request, stage="mfa")
    f = await core.form(request)
    code = f.str("code").replace(" ", "")
    sess = ctx.session
    if ctx.user.totp_enabled and totp_for(ctx.user).verify(code, valid_window=1):
        data = dict(sess.data or {})
        data.pop("mfa_fail", None)
        sess.data = data
        sess.mfa_passed = True
        core.audit(request, "login.mfa_ok", ctx.user.username)
        return core.redirect("/")
    data = dict(sess.data or {})
    data["mfa_fail"] = int(data.get("mfa_fail", 0)) + 1
    sess.data = data
    core.audit(request, "login.mfa_failed", ctx.user.username)
    if data["mfa_fail"] >= 5:
        request.state.db.delete(sess)
        resp = core.redirect("/login")
        resp.delete_cookie(core.SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resp
    return core.render(request, "login_mfa.html", status_code=401, error="That code is not valid.")


@router.post("/logout")
async def logout(request: Request):
    ctx = core.require(request, stage="mfa")
    await core.form(request)
    core.audit(request, "logout", ctx.user.username)
    request.state.db.delete(ctx.session)
    resp = core.redirect("/login")
    resp.delete_cookie(core.SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return resp
