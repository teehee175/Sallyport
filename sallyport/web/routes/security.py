from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import or_, select

from ... import exploits, notify
from ... import settings as settings_mod
from ... import validate as v
from ...agent import client as agent
from ...db.models import Ban, GeoPolicy, Host, Stream, utcnow
from .. import core, queries

router = APIRouter()

DURATIONS = {"60": "1 hour", "1440": "1 day", "10080": "1 week", "43200": "30 days", "0": "Permanent"}


async def _sync_bans(request: Request, user: str) -> None:
    try:
        res = await run_in_threadpool(agent.call, "bans.sync", None, user, 60)
        if not res.get("ok"):
            core.flash(request, f"Ban list saved but not loaded: {res.get('output')}", "warning")
    except agent.AgentError as exc:
        core.flash(request, f"Ban list saved but the agent is unreachable: {exc}", "warning")


@router.get("/security")
def security_page(request: Request):
    core.require(request)
    s = request.state.db
    now = utcnow()
    policies = list(s.execute(select(GeoPolicy).order_by(GeoPolicy.name)).scalars())
    usage = {p.id: 0 for p in policies}
    for h in s.execute(select(Host)).scalars():
        if h.geo_mode == "policy" and h.geo_policy_id in usage:
            usage[h.geo_policy_id] += 1
    for st in s.execute(select(Stream)).scalars():
        if st.geo_policy_id in usage:
            usage[st.geo_policy_id] += 1
    active = list(s.execute(
        select(Ban).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now)).order_by(Ban.created_at.desc())
    ).scalars())
    expired = list(s.execute(
        select(Ban).where(Ban.expires_at <= now).order_by(Ban.expires_at.desc()).limit(50)
    ).scalars())
    try:
        hits = queries.exploit_hits()
    except Exception:
        hits = {}
    st = core.cached_settings(force=True)
    rule_groups = [(label, [r for r in exploits.RULES if r.group == key]) for key, label in exploits.GROUPS.items()]
    custom = [(f"custom-{i}", rx) for i, rx in enumerate(st.get("security.exploit_extra") or [], 1)]
    feed = list(st.get("security.exploit_feed") or [])
    return core.render(request, "security.html", policies=policies, usage=usage, active=active, expired=expired,
                       st=st, durations=DURATIONS, rule_groups=rule_groups, custom=custom, feed=feed, hits=hits,
                       disabled=set(st.get("security.exploit_disabled") or []),
                       hits_total=sum(r["n"] for r in hits.values()))


@router.post("/security/bans")
async def ban_add(request: Request):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    try:
        cidr = v.cidr(f.str("cidr"))
    except v.ValidationError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect(f.str("back") or "/security#bans")
    if v.ip_in_cidrs(core.client_ip(request), [cidr]):
        core.flash(request, "Refusing to ban your own address.", "error")
        return core.redirect("/security#bans")
    minutes = f.int("minutes", 1440, 0, 10 ** 7) or 0
    expires = utcnow() + dt.timedelta(minutes=minutes) if minutes else None
    reason = v.no_ctrl(f.str("reason"), "Reason", 255) or "manual"
    ban = s.execute(select(Ban).where(Ban.cidr == cidr)).scalar_one_or_none()
    if ban is None:
        ban = Ban(cidr=cidr, hits=0)
        s.add(ban)
    ban.reason, ban.source, ban.created_by = reason, "manual", ctx.user.username
    ban.created_at, ban.expires_at = utcnow(), expires
    core.audit(request, "ban.add", cidr, {"minutes": minutes, "reason": reason})
    s.commit()
    await _sync_bans(request, ctx.user.username)
    core.flash(request, f"{cidr} banned{'' if minutes else ' permanently'}.", "success")
    back = f.str("back")
    return core.redirect(back if back.startswith("/") and not back.startswith("//") else "/security#bans")


@router.post("/security/bans/{ban_id}/delete")
async def ban_delete(request: Request, ban_id: int):
    ctx = core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    ban = s.get(Ban, ban_id)
    if ban:
        core.audit(request, "ban.remove", ban.cidr)
        s.delete(ban)
        s.commit()
        await _sync_bans(request, ctx.user.username)
        core.flash(request, f"{ban.cidr} unbanned.", "success")
    return core.redirect("/security#bans")


@router.get("/security/geo/new")
def geo_new(request: Request):
    core.require(request, "operator")
    return core.render(request, "geo_form.html", p=GeoPolicy(name="", mode="block", countries=[], action=403),
                       new=True, error=None)


def _apply_geo(s, f: core.Form, p: GeoPolicy) -> None:
    p.name = v.name(f.str("name"), "Policy name")
    with s.no_autoflush:
        if s.execute(select(GeoPolicy).where(GeoPolicy.name == p.name, GeoPolicy.id != (p.id or 0))).first():
            raise v.ValidationError(f"A policy named {p.name} already exists")
    p.mode = "allow" if f.str("mode") == "allow" else "block"
    p.countries = v.country_codes(f.str("countries"))
    if not p.countries:
        raise v.ValidationError("List at least one country code")
    p.action = 444 if f.str("action") == "444" else 403
    p.notes = f.raw("notes")[:2000] or None


@router.post("/security/geo/new")
async def geo_create(request: Request):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    p = GeoPolicy()
    try:
        _apply_geo(s, f, p)
    except v.ValidationError as exc:
        return core.render(request, "geo_form.html", p=p, new=True, error=str(exc), form=f)
    s.add(p)
    core.changed(request)
    core.audit(request, "geo.create", p.name, {"mode": p.mode, "countries": p.countries})
    core.flash(request, f"Geo policy '{p.name}' created. Attach it to hosts, or make it the default in Settings.",
               "success")
    return core.redirect("/security#geo")


@router.get("/security/geo/{pid}")
def geo_edit(request: Request, pid: int):
    core.require(request)
    p = request.state.db.get(GeoPolicy, pid)
    if p is None:
        return core.redirect("/security")
    return core.render(request, "geo_form.html", p=p, new=False, error=None)


@router.post("/security/geo/{pid}")
async def geo_update(request: Request, pid: int):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    p = s.get(GeoPolicy, pid)
    if p is None:
        return core.redirect("/security")
    try:
        _apply_geo(s, f, p)
    except v.ValidationError as exc:
        s.rollback()
        return core.render(request, "geo_form.html", p=s.get(GeoPolicy, pid), new=False, error=str(exc), form=f)
    core.changed(request)
    core.audit(request, "geo.update", p.name, {"mode": p.mode, "countries": p.countries})
    core.flash(request, "Geo policy saved (pending apply).", "success")
    return core.redirect("/security#geo")


@router.post("/security/geo/{pid}/delete")
async def geo_delete(request: Request, pid: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    p = s.get(GeoPolicy, pid)
    if p is None:
        return core.redirect("/security")
    if settings_mod.get(s, "geo.default_policy_id") == pid:
        settings_mod.put(s, "geo.default_policy_id", None)
    for h in s.execute(select(Host).where(Host.geo_policy_id == pid)).scalars():
        h.geo_mode = "inherit"
        h.geo_policy_id = None
    core.audit(request, "geo.delete", p.name)
    s.delete(p)
    core.changed(request)
    core.invalidate_settings()
    core.flash(request, "Geo policy deleted; hosts using it now inherit the default.", "success")
    return core.redirect("/security#geo")


@router.post("/security/notify-test")
async def notify_test(request: Request):
    core.require(request, "operator")
    url = str(settings_mod.get(request.state.db, "feeds.notify_url") or "")
    if not url:
        core.flash(request, "Set a webhook URL and save first.", "error")
        return core.redirect("/security#feeds")
    err = await run_in_threadpool(notify.send, url, "Sallyport test", ["Test notification from the Security page."])
    core.audit(request, "notify.test", notify.kind(url), {"error": err})
    core.flash(request, f"Webhook failed: {err}" if err else f"Test sent ({notify.kind(url)} format).",
               "error" if err else "success")
    return core.redirect("/security#feeds")


@router.post("/security/exploits")
async def exploits_save(request: Request):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    current = settings_mod.get_all(s)
    try:
        values = {
            "security.exploit_shield": f.bool("shield"),
            "security.exploit_disabled": [r.id for r in exploits.RULES if not f.bool(f"rule_{r.id}")],
            "security.exploit_extra": exploits.clean_extra(f.raw("extra")),
            "autoban.exploit_ban_minutes": f.int("exploit_ban_minutes", 10080, 0, 525600, "First ban"),
            "feeds.enabled": f.bool("feeds_enabled"),
            "feeds.auto_add": f.bool("feeds_auto_add"),
            "feeds.min_severity": f.str("feeds_min_severity") if f.str("feeds_min_severity") in ("low", "medium", "high", "critical") else "medium",
            "feeds.expire_days": f.int("feeds_expire_days", 30, 0, 3650, "Feed pattern expiry"),
            "feeds.notify_url": notify.clean_url(f.str("feeds_notify_url")),
            "feeds.notify_notices": f.bool("feeds_notify_notices"),
        }
    except v.ValidationError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/security#exploits")
    for k, val in values.items():
        settings_mod.put(s, k, val)
    rendered = [k for k in values if k.startswith("security.") and values[k] != current.get(k)]
    if rendered:
        core.changed(request)
    core.audit(request, "settings.exploits", "", values)
    core.invalidate_settings()
    core.flash(request, "Exploit shield saved. Apply the configuration to load rule changes."
               if rendered else "Exploit shield saved. The collector picks up the ban length within a minute.",
               "warning" if rendered else "success")
    return core.redirect("/security#exploits")


@router.post("/security/bots")
async def bots_save(request: Request):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    try:
        values = {
            "bots.default_block_scanners": f.bool("default_block_scanners"),
            "bots.default_block_ai": f.bool("default_block_ai"),
            "bots.default_block_tools": f.bool("default_block_tools"),
            "bots.default_block_empty_ua": f.bool("default_block_empty_ua"),
            "security.block_status": 444 if f.str("block_status") == "444" else 403,
            "autoban.enabled": f.bool("autoban_enabled"),
            "autoban.restart_on_repeat": f.bool("restart_on_repeat"),
            "bans.cloudflare_sync": f.bool("cloudflare_sync"),
            "autoban.window_minutes": f.int("window_minutes", 10, 1, 1440, "Window"),
            "autoban.probe_threshold": f.int("probe_threshold", 5, 1, 10000, "Probe threshold"),
            "autoban.scanner_threshold": f.int("scanner_threshold", 3, 1, 10000, "Scanner threshold"),
            "autoban.catchall_threshold": f.int("catchall_threshold", 15, 1, 10000, "Unknown-host threshold"),
            "autoban.error_threshold": f.int("error_threshold", 60, 1, 100000, "Error threshold"),
            "autoban.ban_minutes": f.int("ban_minutes", 1440, 1, 525600, "Ban duration"),
            "autoban.exempt_cidrs": v.cidrs(f.str("exempt_cidrs")),
        }
    except v.ValidationError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/security#bots")
    old_block = settings_mod.get(s, "security.block_status")
    for k, val in values.items():
        settings_mod.put(s, k, val)
    if old_block != values["security.block_status"]:
        core.changed(request)
    core.audit(request, "settings.bots", "", values)
    core.invalidate_settings()
    core.flash(request, "Bot & auto-ban settings saved. Defaults apply to new hosts; "
                        "the collector picks up thresholds within a minute.", "success")
    return core.redirect("/security#bots")
