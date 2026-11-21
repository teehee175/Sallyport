from __future__ import annotations

import os

import pyotp
import segno
from fastapi import APIRouter, Request
from sqlalchemy import func, select

from ... import security
from ... import validate as v
from ...db.models import AuditLog, User, UserSession
from .. import core

router = APIRouter()


def _admins(s) -> int:
    return s.scalar(select(func.count(User.id)).where(User.role == "admin", User.disabled.is_(False))) or 0


@router.get("/users")
def users_page(request: Request):
    core.require(request, "admin")
    s = request.state.db
    users = list(s.execute(select(User).order_by(User.username)).scalars())
    return core.render(request, "users.html", users=users, roles=core.ROLES)


@router.post("/users/new")
async def user_create(request: Request):
    core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    try:
        username = v.username(f.str("username"))
        role = f.str("role") if f.str("role") in core.ROLES else "viewer"
        password = v.password(f.raw("password"))
        if s.execute(select(User).where(func.lower(User.username) == username)).first():
            raise v.ValidationError(f"User {username} already exists")
    except v.ValidationError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/users")
    s.add(User(username=username, role=role, password_hash=security.hash_password(password),
               must_change_password=True))
    core.audit(request, "user.create", username, {"role": role})
    core.flash(request, f"User {username} created. They must change the password at first login.", "success")
    return core.redirect("/users")


@router.post("/users/{uid}")
async def user_update(request: Request, uid: int):
    ctx = core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    u = s.get(User, uid)
    if u is None:
        return core.redirect("/users")
    action = f.str("action")
    if action == "role":
        role = f.str("role") if f.str("role") in core.ROLES else u.role
        if u.role == "admin" and role != "admin" and _admins(s) <= 1:
            core.flash(request, "Cannot demote the last admin.", "error")
            return core.redirect("/users")
        u.role = role
        core.audit(request, "user.role", u.username, {"role": role})
    elif action == "toggle":
        if u.id == ctx.user.id:
            core.flash(request, "You cannot disable yourself.", "error")
            return core.redirect("/users")
        if u.role == "admin" and not u.disabled and _admins(s) <= 1:
            core.flash(request, "Cannot disable the last admin.", "error")
            return core.redirect("/users")
        u.disabled = not u.disabled
        if u.disabled:
            for sess in s.execute(select(UserSession).where(UserSession.user_id == u.id)).scalars():
                s.delete(sess)
        core.audit(request, "user.disable" if u.disabled else "user.enable", u.username)
    elif action == "password":
        try:
            pw = v.password(f.raw("password"))
        except v.ValidationError as exc:
            core.flash(request, str(exc), "error")
            return core.redirect("/users")
        u.password_hash = security.hash_password(pw)
        u.must_change_password = True
        u.locked_until = None
        u.failed_logins = 0
        for sess in s.execute(select(UserSession).where(UserSession.user_id == u.id)).scalars():
            s.delete(sess)
        core.audit(request, "user.password_reset", u.username)
    elif action == "mfa_reset":
        u.totp_enabled = False
        u.totp_secret_enc = None
        core.audit(request, "user.mfa_reset", u.username)
    elif action == "unlock":
        u.locked_until = None
        u.failed_logins = 0
        core.audit(request, "user.unlock", u.username)
    elif action == "delete":
        if u.id == ctx.user.id:
            core.flash(request, "You cannot delete yourself.", "error")
            return core.redirect("/users")
        if u.role == "admin" and _admins(s) <= 1:
            core.flash(request, "Cannot delete the last admin.", "error")
            return core.redirect("/users")
        core.audit(request, "user.delete", u.username)
        s.delete(u)
        core.flash(request, f"User {u.username} deleted.", "success")
        return core.redirect("/users")
    core.flash(request, f"User {u.username} updated.", "success")
    return core.redirect("/users")


@router.get("/audit")
def audit_page(request: Request):
    core.require(request, "admin")
    s = request.state.db
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(200)
    who = request.query_params.get("user")
    action = request.query_params.get("action")
    if who:
        q = q.where(AuditLog.username == who)
    if action:
        q = q.where(AuditLog.action.startswith(action))
    before = request.query_params.get("before")
    if before and before.isdigit():
        q = q.where(AuditLog.id < int(before))
    rows = list(s.execute(q).scalars())
    return core.render(request, "audit.html", rows=rows, who=who or "", action=action or "")


@router.get("/account")
def account(request: Request):
    ctx = core.require(request, stage="account")
    s = request.state.db
    sessions = list(s.execute(select(UserSession).where(UserSession.user_id == ctx.user.id)
                              .order_by(UserSession.last_seen_at.desc())).scalars())
    return core.render(request, "account.html", sessions=sessions)


@router.get("/account/password")
def password_page(request: Request):
    core.require(request, stage="account")
    return core.render(request, "account_password.html", error=None)


@router.post("/account/password")
async def password_change(request: Request):
    ctx = core.require(request, stage="account")
    f = await core.form(request)
    u = ctx.user
    if not security.verify_password(u.password_hash, f.raw("current")):
        return core.render(request, "account_password.html", error="Current password is wrong.")
    try:
        new = v.password(f.raw("new"))
        if new != f.raw("confirm"):
            raise v.ValidationError("The new passwords do not match")
        if security.verify_password(u.password_hash, new):
            raise v.ValidationError("Choose a different password")
    except v.ValidationError as exc:
        return core.render(request, "account_password.html", error=str(exc))
    u.password_hash = security.hash_password(new)
    u.must_change_password = False
    s = request.state.db
    for sess in s.execute(select(UserSession).where(UserSession.user_id == u.id,
                                                    UserSession.id != ctx.session.id)).scalars():
        s.delete(sess)
    core.audit(request, "account.password", u.username)
    core.flash(request, "Password changed. Other sessions were signed out.", "success")
    return core.redirect("/account")


@router.get("/account/mfa")
def mfa_setup(request: Request):
    ctx = core.require(request, stage="account")
    u = ctx.user
    if u.totp_enabled:
        return core.render(request, "account_mfa.html", enrolled=True, qr=None, secret=None, error=None)
    data = dict(ctx.session.data or {})
    secret = data.get("pending_totp") or pyotp.random_base32()
    data["pending_totp"] = secret
    ctx.session.data = data
    uri = pyotp.TOTP(secret).provisioning_uri(name=u.username, issuer_name="Sallyport")
    qr = segno.make(uri, error="m").svg_inline(scale=5, dark="#111827", light="#ffffff")
    return core.render(request, "account_mfa.html", enrolled=False, qr=qr, secret=secret, error=None)


@router.post("/account/mfa")
async def mfa_enable(request: Request):
    ctx = core.require(request, stage="account")
    f = await core.form(request)
    u = ctx.user
    data = dict(ctx.session.data or {})
    if f.str("action") == "disable":
        if not security.verify_password(u.password_hash, f.raw("password")):
            core.flash(request, "Password incorrect; MFA left enabled.", "error")
            return core.redirect("/account/mfa")
        if core.cached_settings().get("security.require_mfa"):
            core.flash(request, "MFA is required for all users.", "error")
            return core.redirect("/account/mfa")
        u.totp_enabled = False
        u.totp_secret_enc = None
        core.audit(request, "account.mfa_disable", u.username)
        core.flash(request, "Two-factor authentication disabled.", "success")
        return core.redirect("/account")
    secret = data.get("pending_totp")
    if not secret or not pyotp.TOTP(secret).verify(f.str("code").replace(" ", ""), valid_window=1):
        core.flash(request, "That code did not match. Scan the QR code again and retry.", "error")
        return core.redirect("/account/mfa")
    u.totp_secret_enc = security.encrypt(os.environ["SALLYPORT_SECRET_KEY"], secret)
    u.totp_enabled = True
    data.pop("pending_totp", None)
    ctx.session.data = data
    core.audit(request, "account.mfa_enable", u.username)
    core.flash(request, "Two-factor authentication enabled.", "success")
    return core.redirect("/account")


@router.post("/account/sessions/{sid}/revoke")
async def session_revoke(request: Request, sid: str):
    ctx = core.require(request, stage="account")
    await core.form(request)
    s = request.state.db
    sess = s.get(UserSession, sid)
    if sess and sess.user_id == ctx.user.id and sess.id != ctx.session.id:
        s.delete(sess)
        core.flash(request, "Session signed out.", "success")
    return core.redirect("/account")
