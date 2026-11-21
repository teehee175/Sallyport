from __future__ import annotations

import re
from typing import List, Tuple

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from ... import security
from ... import settings as settings_mod
from ... import validate as v
from ...agent import client as agent
from ...db.models import DnsProvider, Host
from .. import core, queries

router = APIRouter()

MODES = {"off": "Off", "token": "Dashboard-managed", "api": "Automatic (Cloudflare API)"}
# Registrable suffixes with two labels, so "app.example.com.au" splits as app / example.com.au.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "org.nz", "net.nz", "co.jp", "com.br", "com.cn", "co.za", "com.sg", "com.hk", "co.in",
}
_ACCOUNT_RE = re.compile(r"^[0-9a-f]{32}$")


def split_hostname(host: str) -> Tuple[str, str]:
    """(subdomain, domain) as the Cloudflare route form asks for them (best guess of the zone)."""
    labels = host.split(".")
    n = 3 if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES else 2
    return ".".join(labels[:-n]), ".".join(labels[-n:])


def tunnel_rows(s, st: dict) -> Tuple[List[dict], List[Host]]:
    rows, others = [], []
    for h in s.execute(select(Host).order_by(Host.name)).scalars():
        if h.tunnel and h.tls_mode != "passthrough":
            service = settings_mod.tunnel_route_url(st, h.tls_mode, h.force_https)
            for d in h.domains or []:
                sub, zone = split_hostname(d)
                rows.append({"domain": d, "sub": sub, "zone": zone, "host": h, "service": service})
        elif h.tls_mode != "passthrough":
            others.append(h)
    return rows, others


@router.get("/tunnel")
async def tunnel_page(request: Request):
    ctx = core.require(request)
    s = request.state.db
    try:
        status = await run_in_threadpool(agent.call, "tunnel.status", None, ctx.user.username, 30)
        err = None
    except agent.AgentError as exc:
        status, err = {}, str(exc)
    st = core.cached_settings(force=True)
    rows, others = tunnel_rows(s, st)
    try:
        activity = await run_in_threadpool(queries.tunnel_activity)
    except Exception:
        activity = {}
    providers =[p for p in s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars() if p.kind == "cloudflare"]
    return core.render(request, "tunnel.html", status=status, error=err, rows=rows, others=others,
                       st=st, providers=providers, modes=MODES, activity=activity,
                       service=settings_mod.tunnel_service_url(st))


@router.post("/tunnel")
async def tunnel_save(request: Request):
    ctx = core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    current = settings_mod.get_all(s)
    mode = f.str("mode") if f.str("mode") in MODES else "off"
    location = "remote" if f.str("location") == "remote" else "local"
    values = {"tunnel.mode": mode, "tunnel.location": location}
    try:
        if location == "remote":
            cidrs = v.connector_cidrs(f.str("remote_cidrs"))
            if mode != "off" and not cidrs:
                raise v.ValidationError("List the machine running cloudflared: its IP or a small subnet")
            if mode != "off" and not (current.get("general.server_ip") or current.get("admin.listen_ip")):
                raise v.ValidationError("Set this server's LAN IP under Settings → Edge first")
            values["tunnel.remote_cidrs"] = cidrs
        if mode == "token" and location == "local":
            token = re.sub(r"\s+", "", f.raw("token"))
            if token.startswith("--token"):
                token = token[len("--token"):]
            if token:
                await run_in_threadpool(agent.call, "tunnel.check_token", {"token": token}, ctx.user.username, 15)
                values["tunnel.token_sealed"] = security.seal(token)
            elif not current.get("tunnel.token_sealed"):
                raise v.ValidationError("Paste the tunnel token")
        if mode == "api":
            pid = f.int("provider_id", None)
            prov = s.get(DnsProvider, pid) if pid else None
            if prov is None or prov.kind != "cloudflare":
                raise v.ValidationError("Choose a Cloudflare DNS provider (its API token is used)")
            account = f.str("account_id").lower()
            if not _ACCOUNT_RE.match(account):
                raise v.ValidationError("The account ID is the 32-character hex ID shown in the Cloudflare dashboard")
            values.update({
                "tunnel.provider_id": prov.id,
                "tunnel.account_id": account,
                "tunnel.name": v.slug(f.str("name") or "sallyport", "Tunnel name"),
                "tunnel.dns_replace": f.bool("dns_replace"),
            })
    except (v.ValidationError, agent.AgentError) as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/tunnel#setup")
    for k, val in values.items():
        settings_mod.put(s, k, val)

    def listener(st: dict) -> tuple:
        return st.get("tunnel.mode") != "off", st.get("tunnel.location"), st.get("tunnel.remote_cidrs")

    listener_changed = listener(current) != listener({**current, **values})
    if listener_changed:
        core.changed(request)
    core.audit(request, "tunnel.configure", mode, {"mode": mode, "token_changed": "tunnel.token_sealed" in values})
    s.commit()
    core.invalidate_settings()
    if listener_changed and mode != "off":
        core.flash(request, "Saved. Apply the configuration to update nginx's tunnel listener.", "warning")
    try:
        res = await run_in_threadpool(agent.call, "tunnel.configure", None, ctx.user.username, 30)
    except agent.AgentError as exc:
        core.flash(request, f"Saved, but cloudflared could not be (re)configured: {exc}", "error")
        return core.redirect("/tunnel")
    return core.redirect(f"/jobs/{res['job_id']}?back=/tunnel")


@router.post("/tunnel/{action}")
async def tunnel_action(request: Request, action: str):
    ctx = core.require(request, "operator")
    await core.form(request)
    cmd = {"sync": "tunnel.sync", "restart": "tunnel.configure"}.get(action)
    if cmd is None:
        return core.redirect("/tunnel")
    try:
        res = await run_in_threadpool(agent.call, cmd, None, ctx.user.username, 30)
    except agent.AgentError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/tunnel")
    core.audit(request, f"tunnel.{action}", "")
    return core.redirect(f"/jobs/{res['job_id']}?back=/tunnel")
