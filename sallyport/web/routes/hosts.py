from __future__ import annotations

import re
import secrets
from typing import List, Optional

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ... import validate as v
from ...agent import client as agent
from ...db.models import Certificate, DnsProvider, GeoPolicy, Host, Location, Upstream, UpstreamServer
from .. import core

router = APIRouter()


def _choices(s):
    return {
        "upstreams": list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()),
        "certs": list(s.execute(select(Certificate).order_by(Certificate.name)).scalars()),
        "policies": list(s.execute(select(GeoPolicy).order_by(GeoPolicy.name)).scalars()),
        "providers": list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars()),
    }


def _domain_owner(s, domains: List[str], exclude_id: Optional[int]) -> Optional[str]:
    with s.no_autoflush:
        hosts = list(s.execute(select(Host)).scalars())
    for h in hosts:
        if h.id == exclude_id:
            continue
        clash = set(h.domains or []) & set(domains)
        if clash:
            return f"{', '.join(sorted(clash))} already belongs to host '{h.name}'"
    admin = (core.cached_settings().get("admin.fqdn") or "").lower()
    if admin and admin in domains:
        return f"{admin} is the admin panel FQDN"
    return None


def _maint_from_form(f: core.Form, old: dict) -> dict:
    if not f.bool("m_enabled"):
        d = dict(old or {})
        d["enabled"] = False
        return d
    key = f.str("m_key") or (old or {}).get("key") or secrets.token_urlsafe(18)
    return {
        "enabled": True,
        "unlock_path": v.location_path(f.str("m_unlock_path") or "/__unlock", "exact"),
        "key": v.url_safe_secret(key),
        "cookie_name": v.cookie_name(f.str("m_cookie_name") or "sp_unlock"),
        "cookie_value": v.cookie_value(f.str("m_cookie_value") or (old or {}).get("cookie_value")
                                       or secrets.token_urlsafe(12)),
        "cookie_domain": v.cookie_domain(f.str("m_cookie_domain")),
        "cookie_max_age": f.int("m_cookie_max_age", 604800, 60, 31536000, "Cookie lifetime"),
        "status": 200 if f.str("m_status") == "200" else 503,
        "html": v.text_block(f.raw("m_html"), "Maintenance page", 200000),
    }


def _apply_host_form(s, f: core.Form, h: Host) -> None:
    h.name = v.name(f.str("name"), "Host name")
    h.domains = v.domains(f.str("domains"))
    if not h.domains:
        raise v.ValidationError("At least one domain is required")
    clash = _domain_owner(s, h.domains, h.id)
    if clash:
        raise v.ValidationError(clash)
    h.tls_mode = f.str("tls_mode") if f.str("tls_mode") in ("terminate", "passthrough", "none") else "terminate"
    h.force_https = f.bool("force_https")
    h.hsts = f.bool("hsts")
    h.enabled = f.bool("enabled")
    cert_id = f.int("certificate_id", None)
    h.certificate_id = cert_id if cert_id and s.get(Certificate, cert_id) else None
    pt = f.int("passthrough_upstream_id", None)
    h.passthrough_upstream_id = pt if pt and s.get(Upstream, pt) else None
    h.passthrough_proxy_protocol = f.bool("passthrough_proxy_protocol")
    if h.tls_mode == "passthrough" and not h.passthrough_upstream_id:
        raise v.ValidationError("Passthrough hosts need a backend upstream (the backend terminates TLS)")
    h.allow_cidrs = v.cidrs(f.str("allow_cidrs"))
    h.deny_cidrs = v.cidrs(f.str("deny_cidrs"))
    h.geo_mode = f.str("geo_mode") if f.str("geo_mode") in ("inherit", "off", "policy") else "inherit"
    gp = f.int("geo_policy_id", None)
    h.geo_policy_id = gp if gp and s.get(GeoPolicy, gp) else None
    if h.geo_mode == "policy" and not h.geo_policy_id:
        raise v.ValidationError("Choose a geo policy or set geo blocking to 'inherit'/'off'")
    h.bot_block_scanners = f.bool("bot_block_scanners")
    h.bot_block_ai = f.bool("bot_block_ai")
    h.bot_block_tools = f.bool("bot_block_tools")
    h.bot_block_empty_ua = f.bool("bot_block_empty_ua")
    h.probe_shield = f.bool("probe_shield")
    h.block_multipart = f.bool("block_multipart")
    h.tunnel = f.bool("tunnel") and h.tls_mode != "passthrough"
    h.tunnel_only = h.tunnel and f.bool("tunnel_only")
    h.rate_limit_rps = f.int("rate_limit_rps", None, 1, 100000, "Rate limit")
    h.rate_limit_burst = f.int("rate_limit_burst", 50, 0, 100000, "Burst") or 0
    h.security_headers = f.bool("security_headers")
    h.response_headers = v.headers(f.raw("response_headers"))
    h.client_max_body_size = v.size(f.str("client_max_body_size"))
    h.maintenance = _maint_from_form(f, h.maintenance or {})
    h.notes = f.raw("notes")[:4000] or None


def _quick_upstream(s, f: core.Form, name_hint: str) -> Optional[int]:
    mode = f.str("up_mode")
    if mode == "existing":
        uid = f.int("upstream_id", None)
        return uid if uid and s.get(Upstream, uid) else None
    if mode != "new":
        return None
    targets = v.split_list(f.str("new_up_targets"))
    if not targets:
        raise v.ValidationError("Enter at least one backend address (host:port)")
    base = re.sub(r"[^a-z0-9_-]+", "-", name_hint.lower()).strip("-")[:40] or "upstream"
    name, n = base, 1
    while s.execute(select(Upstream).where(Upstream.name == name)).scalar_one_or_none():
        n += 1
        name = f"{base}-{n}"
    up = Upstream(name=name, protocol="https" if f.str("new_up_proto") == "https" else "http")
    for t in targets:
        addr, port = _split_target(t, 443 if up.protocol == "https" else 80)
        up.servers.append(UpstreamServer(address=addr, port=port))
    s.add(up)
    s.flush()
    return up.id


def _split_target(t: str, default_port: int):
    t = t.strip()
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", t)
    if m:
        return v.upstream_address(m.group(1)), v.port(m.group(2) or default_port)
    if t.count(":") == 1:
        a, p = t.split(":")
        return v.upstream_address(a), v.port(p)
    return v.upstream_address(t), default_port


def _quick_cert(s, f: core.Form, h: Host) -> Optional[Certificate]:
    mode = f.str("cert_mode")
    if mode not in ("new_dns", "new_http", "new_self"):
        return None
    kind = {"new_dns": "acme_dns", "new_http": "acme_http", "new_self": "selfsigned"}[mode]
    domains = list(h.domains)
    if kind == "acme_http" and any(d.startswith("*.") for d in domains):
        raise v.ValidationError("Wildcard domains need a DNS-01 certificate")
    prov = None
    if kind == "acme_dns":
        pid = f.int("dns_provider_id", None)
        prov = s.get(DnsProvider, pid) if pid else None
        if prov is None:
            raise v.ValidationError("Choose a DNS provider for the new certificate (or add one under DNS providers)")
    base = re.sub(r"[^a-z0-9_.-]+", "-", domains[0].replace("*.", "wildcard.").lower())[:56]
    name, n = base, 1
    while s.execute(select(Certificate).where(Certificate.name == name)).scalar_one_or_none():
        n += 1
        name = f"{base}-{n}"
    cert = Certificate(name=name, kind=kind, domains=domains, dns_provider_id=prov.id if prov else None)
    s.add(cert)
    s.flush()
    h.certificate_id = cert.id
    return cert


@router.get("/hosts")
def hosts_list(request: Request):
    core.require(request)
    s = request.state.db
    hosts = list(s.execute(
        select(Host).options(selectinload(Host.locations), selectinload(Host.certificate)).order_by(Host.name)
    ).scalars())
    ups = {u.id: u for u in s.execute(select(Upstream)).scalars()}
    return core.render(request, "hosts.html", hosts=hosts, upstreams=ups)


@router.get("/hosts/new")
def host_new(request: Request):
    core.require(request, "operator")
    st = core.cached_settings()
    h = Host(
        name="", domains=[], enabled=True, tls_mode="terminate", force_https=True, hsts=True,
        geo_mode="inherit", probe_shield=True, security_headers=True, rate_limit_burst=50,
        bot_block_scanners=bool(st.get("bots.default_block_scanners", True)),
        bot_block_ai=bool(st.get("bots.default_block_ai")),
        bot_block_tools=bool(st.get("bots.default_block_tools")),
        bot_block_empty_ua=bool(st.get("bots.default_block_empty_ua")),
        allow_cidrs=[], deny_cidrs=[], response_headers={}, maintenance={}, tunnel=False,
    )
    return core.render(request, "host_form.html", h=h, new=True, error=None, **_choices(request.state.db))


async def _legacy_warning(user: str, domains: List[str]) -> Optional[str]:
    try:
        scan = await run_in_threadpool(agent.call, "legacy.scan", None, user, 30)
    except agent.AgentError:
        return None
    names = {}
    for e in scan:
        if e.get("enabled") and e.get("context") == "http":
            for srv in e.get("servers", []):
                for n in srv.get("server_name", []):
                    names[n.lower()] = e["name"]
    clash = sorted({f"{d} ({names[d]})" for d in domains if d in names})
    if clash:
        return ("These domains are also defined in legacy nginx files, which Sallyport loads after its own "
                "config: " + ", ".join(clash) + ". Disable the legacy file under Config → Legacy once migrated.")
    return None


@router.post("/hosts/new")
async def host_create(request: Request):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    h = Host(locations=[])
    try:
        _apply_host_form(s, f, h)
        s.add(h)
        s.flush()
        up_id = _quick_upstream(s, f, h.name)
        if h.tls_mode != "passthrough":
            if up_id:
                send_host = f.str("upstream_host")
                h.locations.append(Location(path="/", match_type="prefix", action="proxy", upstream_id=up_id,
                                            websocket=True, preserve_host=True,
                                            upstream_host=v.hostname(send_host) if send_host else None))
            if h.tls_mode == "terminate":
                cert = _quick_cert(s, f, h)
            else:
                cert = None
        else:
            cert = None
    except v.ValidationError as exc:
        s.rollback()
        return core.render(request, "host_form.html", h=Host(maintenance={}, locations=[]), new=True,
                           error=str(exc), form=f, **_choices(s))
    core.changed(request)
    core.audit(request, "host.create", h.name, {"domains": h.domains})
    s.commit()
    warn = await _legacy_warning(ctx.user.username, h.domains)
    if warn:
        core.flash(request, warn, "warning")
    if cert is not None and cert.kind != "existing":
        try:
            res = await run_in_threadpool(agent.call, "cert.issue", {"cert_id": cert.id}, ctx.user.username, 30)
            core.flash(request, f"Certificate '{cert.name}' is being issued (job #{res['job_id']}). "
                                "The host serves a temporary self-signed certificate until it is ready.", "info")
        except agent.AgentError as exc:
            core.flash(request, f"Could not start certificate issuance: {exc}", "error")
    core.flash(request, f"Host '{h.name}' created. Review & apply to make it live.", "success")
    return core.redirect(f"/hosts/{h.id}")


@router.get("/hosts/{host_id}")
def host_edit(request: Request, host_id: int):
    core.require(request)
    s = request.state.db
    h = s.get(Host, host_id)
    if h is None:
        return core.render(request, "error.html", status_code=404, title="Host not found", message="")
    return core.render(request, "host_form.html", h=h, new=False, error=None, **_choices(s))


@router.post("/hosts/{host_id}")
async def host_update(request: Request, host_id: int):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    h = s.get(Host, host_id)
    if h is None:
        return core.redirect("/hosts")
    try:
        _apply_host_form(s, f, h)
        cert = _quick_cert(s, f, h) if h.tls_mode == "terminate" else None
    except v.ValidationError as exc:
        s.rollback()
        h = s.get(Host, host_id)
        return core.render(request, "host_form.html", h=h, new=False, error=str(exc), form=f, **_choices(s))
    core.changed(request)
    core.audit(request, "host.update", h.name, {"domains": h.domains})
    s.commit()
    warn = await _legacy_warning(ctx.user.username, h.domains)
    if warn:
        core.flash(request, warn, "warning")
    if cert is not None:
        try:
            res = await run_in_threadpool(agent.call, "cert.issue", {"cert_id": cert.id}, ctx.user.username, 30)
            core.flash(request, f"Certificate '{cert.name}' is being issued (job #{res['job_id']}).", "info")
        except agent.AgentError as exc:
            core.flash(request, f"Could not start certificate issuance: {exc}", "error")
    core.flash(request, "Saved. Review & apply to make it live.", "success")
    return core.redirect(f"/hosts/{h.id}")


@router.post("/hosts/{host_id}/toggle")
async def host_toggle(request: Request, host_id: int):
    core.require(request, "operator")
    await core.form(request)
    h = request.state.db.get(Host, host_id)
    if h:
        h.enabled = not h.enabled
        core.changed(request)
        core.audit(request, "host.enable" if h.enabled else "host.disable", h.name)
        core.flash(request, f"Host '{h.name}' {'enabled' if h.enabled else 'disabled'} (pending apply).", "success")
    return core.redirect("/hosts")


@router.post("/hosts/{host_id}/delete")
async def host_delete(request: Request, host_id: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    h = s.get(Host, host_id)
    if h:
        core.audit(request, "host.delete", h.name, {"domains": h.domains})
        s.delete(h)
        core.changed(request)
        core.flash(request, f"Host '{h.name}' deleted (pending apply).", "success")
    return core.redirect("/hosts")


def _apply_location_form(s, f: core.Form, loc: Location) -> None:
    mt = f.str("match_type") if f.str("match_type") in ("prefix", "exact", "regex", "iregex") else "prefix"
    loc.match_type = mt
    loc.path = v.location_path(f.str("path"), mt)
    loc.action = f.str("action") if f.str("action") in ("proxy", "redirect", "return") else "proxy"
    uid = f.int("upstream_id", None)
    loc.upstream_id = uid if uid and s.get(Upstream, uid) else None
    if loc.action == "proxy" and not loc.upstream_id:
        raise v.ValidationError("Choose an upstream to proxy to")
    loc.path_mode = f.str("path_mode") if f.str("path_mode") in ("keep", "strip", "replace") else "keep"
    if mt in ("regex", "iregex") and loc.path_mode != "keep":
        raise v.ValidationError("Regex locations can only forward the original path")
    if loc.path_mode == "strip" and mt == "prefix" and not loc.path.endswith("/"):
        raise v.ValidationError("To strip a prefix, end the path with / (e.g. /api/)")
    loc.upstream_path = v.upstream_path(f.str("upstream_path")) if loc.path_mode == "replace" else None
    if loc.path_mode == "replace" and not loc.upstream_path:
        raise v.ValidationError("Enter the upstream path that replaces the prefix")
    loc.redirect_url = v.redirect_url(f.str("redirect_url")) if loc.action == "redirect" else None
    loc.redirect_code = f.int("redirect_code", 301, 301, 308, "Redirect code") or 301
    loc.return_code = f.int("return_code", 404, 200, 599, "Status code") or 404
    loc.return_body = v.text_block(f.raw("return_body"), "Response body", 10000) or None
    loc.websocket = f.bool("websocket")
    host_mode = f.str("host_mode")
    loc.preserve_host = host_mode != "address"
    loc.upstream_host = None
    if host_mode == "custom" and loc.action == "proxy":
        if not f.str("upstream_host"):
            raise v.ValidationError("Enter the hostname the backend expects")
        loc.upstream_host = v.hostname(f.str("upstream_host"))
    loc.connect_timeout = f.int("connect_timeout", 10, 1, 300, "Connect timeout") or 10
    loc.read_timeout = f.int("read_timeout", 60, 1, 86400, "Read timeout") or 60
    loc.send_timeout = f.int("send_timeout", 60, 1, 86400, "Send timeout") or 60
    loc.buffering = f.bool("buffering")
    loc.client_max_body_size = v.size(f.str("client_max_body_size"))
    loc.request_headers = v.headers(f.raw("request_headers"))
    loc.response_headers = v.headers(f.raw("response_headers"))
    loc.allow_cidrs = v.cidrs(f.str("allow_cidrs"))
    loc.maintenance_bypass = f.bool("maintenance_bypass")
    loc.sort_order = f.int("sort_order", 100, 0, 10000, "Order") or 100
    loc.enabled = f.bool("enabled")


def _loc_defaults() -> Location:
    return Location(path="/", match_type="prefix", action="proxy", path_mode="keep", websocket=True,
                    preserve_host=True, connect_timeout=10, read_timeout=60, send_timeout=60, buffering=True,
                    request_headers={}, response_headers={}, allow_cidrs=[], redirect_code=301,
                    return_code=404, sort_order=100, enabled=True, maintenance_bypass=False)


@router.get("/hosts/{host_id}/locations/new")
def location_new(request: Request, host_id: int):
    core.require(request, "operator")
    s = request.state.db
    h = s.get(Host, host_id)
    if h is None:
        return core.redirect("/hosts")
    return core.render(request, "location_form.html", h=h, loc=_loc_defaults(), new=True, error=None,
                       upstreams=list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()))


@router.post("/hosts/{host_id}/locations/new")
async def location_create(request: Request, host_id: int):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    h = s.get(Host, host_id)
    if h is None:
        return core.redirect("/hosts")
    loc = _loc_defaults()
    try:
        _apply_location_form(s, f, loc)
        if any(l.path == loc.path and l.match_type == loc.match_type for l in h.locations):
            raise v.ValidationError(f"{loc.path} already exists on this host")
    except v.ValidationError as exc:
        return core.render(request, "location_form.html", h=h, loc=loc, new=True, error=str(exc), form=f,
                           upstreams=list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()))
    h.locations.append(loc)
    core.changed(request)
    core.audit(request, "location.create", f"{h.name}{loc.path}")
    core.flash(request, f"Path {loc.path} added (pending apply).", "success")
    return core.redirect(f"/hosts/{h.id}")


@router.get("/locations/{loc_id}")
def location_edit(request: Request, loc_id: int):
    core.require(request)
    s = request.state.db
    loc = s.get(Location, loc_id)
    if loc is None:
        return core.redirect("/hosts")
    return core.render(request, "location_form.html", h=loc.host, loc=loc, new=False, error=None,
                       upstreams=list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()))


@router.post("/locations/{loc_id}")
async def location_update(request: Request, loc_id: int):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    loc = s.get(Location, loc_id)
    if loc is None:
        return core.redirect("/hosts")
    try:
        _apply_location_form(s, f, loc)
        if any(l.id != loc.id and l.path == loc.path and l.match_type == loc.match_type for l in loc.host.locations):
            raise v.ValidationError(f"{loc.path} already exists on this host")
    except v.ValidationError as exc:
        s.rollback()
        loc = s.get(Location, loc_id)
        return core.render(request, "location_form.html", h=loc.host, loc=loc, new=False, error=str(exc), form=f,
                           upstreams=list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()))
    core.changed(request)
    core.audit(request, "location.update", f"{loc.host.name}{loc.path}")
    core.flash(request, "Path saved (pending apply).", "success")
    return core.redirect(f"/hosts/{loc.host_id}")


@router.post("/locations/{loc_id}/delete")
async def location_delete(request: Request, loc_id: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    loc = s.get(Location, loc_id)
    if loc is None:
        return core.redirect("/hosts")
    host_id = loc.host_id
    core.audit(request, "location.delete", f"{loc.host.name}{loc.path}")
    s.delete(loc)
    core.changed(request)
    core.flash(request, "Path removed (pending apply).", "success")
    return core.redirect(f"/hosts/{host_id}")
