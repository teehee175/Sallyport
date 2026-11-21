from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ... import validate as v
from ...db.models import Host, Location, Stream, Upstream, UpstreamServer
from .. import core

router = APIRouter()


def usage(s, up_id: int) -> dict:
    locs = list(s.execute(select(Location).where(Location.upstream_id == up_id)).scalars())
    hosts = list(s.execute(select(Host).where(Host.passthrough_upstream_id == up_id)).scalars())
    streams = list(s.execute(select(Stream).where(Stream.upstream_id == up_id)).scalars())
    return {"locations": locs, "passthrough": hosts, "streams": streams,
            "total": len(locs) + len(hosts) + len(streams)}


def _apply(s, f: core.Form, up: Upstream) -> None:
    up.name = v.slug(f.str("name"), "Upstream name")
    with s.no_autoflush:
        clash = s.execute(
            select(Upstream).where(Upstream.name == up.name, Upstream.id != (up.id or 0))
        ).scalar_one_or_none()
    if clash:
        raise v.ValidationError(f"An upstream named {up.name} already exists")
    up.protocol = "https" if f.str("protocol") == "https" else "http"
    up.lb_method = f.str("lb_method") if f.str("lb_method") in ("round_robin", "least_conn", "ip_hash", "random") \
        else "round_robin"
    up.keepalive = f.int("keepalive", 16, 0, 512, "Keepalive") or 0
    up.tls_verify = f.bool("tls_verify")
    up.tls_sni = v.hostname(f.str("tls_sni")) if f.str("tls_sni") else None
    up.notes = f.raw("notes")[:4000] or None
    addrs, ports = f.list("srv_address"), f.list("srv_port")
    weights, backups = f.list("srv_weight"), f.list("srv_flags")
    max_fails, fail_timeouts = f.list("srv_max_fails"), f.list("srv_fail_timeout")
    servers = []
    for i, addr in enumerate(addrs):
        if not addr:
            continue
        flag = backups[i] if i < len(backups) else ""
        servers.append(UpstreamServer(
            address=v.upstream_address(addr),
            port=v.port(ports[i] if i < len(ports) else "", f"Port for {addr}"),
            weight=v.int_range(weights[i] if i < len(weights) and weights[i] else 1, 1, 1000, "Weight"),
            max_fails=v.int_range(max_fails[i] if i < len(max_fails) and max_fails[i] else 3, 0, 100, "Max fails"),
            fail_timeout=v.int_range(fail_timeouts[i] if i < len(fail_timeouts) and fail_timeouts[i] else 10,
                                     1, 3600, "Fail timeout"),
            backup=flag == "backup",
            down=flag == "down",
        ))
    if not servers:
        raise v.ValidationError("Add at least one server")
    if up.lb_method in ("ip_hash", "random") and any(x.backup for x in servers):
        raise v.ValidationError("Backup servers cannot be combined with ip_hash/random balancing")
    up.servers.clear()
    if up.id:
        s.flush()
    up.servers.extend(servers)


def _blank() -> Upstream:
    return Upstream(name="", protocol="http", lb_method="round_robin", keepalive=16, tls_verify=False,
                    servers=[UpstreamServer(address="", port=80, weight=1, max_fails=3, fail_timeout=10)])


@router.get("/upstreams")
def upstream_list(request: Request):
    core.require(request)
    s = request.state.db
    ups = list(s.execute(select(Upstream).options(selectinload(Upstream.servers)).order_by(Upstream.name)).scalars())
    used = {u.id: usage(s, u.id) for u in ups}
    return core.render(request, "upstreams.html", upstreams=ups, used=used)


@router.get("/upstreams/new")
def upstream_new(request: Request):
    core.require(request, "operator")
    return core.render(request, "upstream_form.html", up=_blank(), new=True, error=None, used=None)


@router.post("/upstreams/new")
async def upstream_create(request: Request):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    up = Upstream(servers=[])
    try:
        _apply(s, f, up)
        s.add(up)
        s.flush()
    except v.ValidationError as exc:
        s.rollback()
        return core.render(request, "upstream_form.html", up=_from_form(f), new=True, error=str(exc), form=f,
                           used=None)
    core.changed(request)
    core.audit(request, "upstream.create", up.name)
    core.flash(request, f"Upstream '{up.name}' created.", "success")
    return core.redirect("/upstreams")


def _from_form(f: core.Form) -> Upstream:
    up = Upstream(name=f.str("name"), protocol=f.str("protocol"), lb_method=f.str("lb_method"),
                  keepalive=f.str("keepalive"), tls_verify=f.bool("tls_verify"), tls_sni=f.str("tls_sni"),
                  notes=f.raw("notes"), servers=[])
    flags = f.list("srv_flags")
    for i, a in enumerate(f.list("srv_address")):
        up.servers.append(UpstreamServer(
            address=a, port=(f.list("srv_port") + [""] * 99)[i], weight=(f.list("srv_weight") + [""] * 99)[i],
            max_fails=(f.list("srv_max_fails") + [""] * 99)[i],
            fail_timeout=(f.list("srv_fail_timeout") + [""] * 99)[i],
            backup=(flags + [""] * 99)[i] == "backup", down=(flags + [""] * 99)[i] == "down"))
    return up


@router.get("/upstreams/{up_id}")
def upstream_edit(request: Request, up_id: int):
    core.require(request)
    s = request.state.db
    up = s.get(Upstream, up_id)
    if up is None:
        return core.redirect("/upstreams")
    return core.render(request, "upstream_form.html", up=up, new=False, error=None, used=usage(s, up_id))


@router.post("/upstreams/{up_id}")
async def upstream_update(request: Request, up_id: int):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    up = s.get(Upstream, up_id)
    if up is None:
        return core.redirect("/upstreams")
    try:
        _apply(s, f, up)
    except v.ValidationError as exc:
        s.rollback()
        form_up = _from_form(f)
        form_up.id = up_id
        return core.render(request, "upstream_form.html", up=form_up, new=False, error=str(exc), form=f,
                           used=usage(s, up_id))
    core.changed(request)
    core.audit(request, "upstream.update", up.name)
    core.flash(request, f"Upstream '{up.name}' saved (pending apply).", "success")
    return core.redirect("/upstreams")


@router.post("/upstreams/{up_id}/delete")
async def upstream_delete(request: Request, up_id: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    up = s.get(Upstream, up_id)
    if up is None:
        return core.redirect("/upstreams")
    u = usage(s, up_id)
    if u["total"]:
        core.flash(request, f"'{up.name}' is still used by {u['total']} route(s); remove those first.", "error")
        return core.redirect(f"/upstreams/{up_id}")
    core.audit(request, "upstream.delete", up.name)
    s.delete(up)
    core.changed(request)
    core.flash(request, f"Upstream '{up.name}' deleted.", "success")
    return core.redirect("/upstreams")
