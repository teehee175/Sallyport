from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import select

from ... import paths
from ... import validate as v
from ...db.models import GeoPolicy, Stream, Upstream
from .. import core

router = APIRouter()

RESERVED = {22: "SSH", 80: "HTTP", 443: "HTTPS", 5432: "PostgreSQL", 9090: "Cockpit", 8099: "admin app"}


def _choices(s):
    return {
        "upstreams": list(s.execute(select(Upstream).order_by(Upstream.name)).scalars()),
        "policies": list(s.execute(select(GeoPolicy).order_by(GeoPolicy.name)).scalars()),
    }


def _apply(s, f: core.Form, st: Stream) -> None:
    st.name = v.slug(f.str("name"), "Stream name")
    with s.no_autoflush:
        clash = s.execute(select(Stream).where(Stream.name == st.name, Stream.id != (st.id or 0))).scalar_one_or_none()
    if clash:
        raise v.ValidationError(f"A stream named {st.name} already exists")
    st.protocol = f.str("protocol") if f.str("protocol") in ("tcp", "udp", "both") else "tcp"
    st.listen_port = v.port(f.str("listen_port"), "Listen port")
    admin_port = int(core.cached_settings().get("admin.port") or 8443)
    lo, hi = paths.INTERNAL_PORT_RANGE
    if st.listen_port in RESERVED or st.listen_port == admin_port or lo <= st.listen_port <= hi:
        what = RESERVED.get(st.listen_port, "Sallyport internal use")
        raise v.ValidationError(f"Port {st.listen_port} is reserved ({what})")
    protos = {"tcp", "udp"} if st.protocol == "both" else {st.protocol}
    with s.no_autoflush:
        others = list(s.execute(select(Stream).where(Stream.listen_port == st.listen_port,
                                                     Stream.id != (st.id or 0))).scalars())
    for other in others:
        other_protos = {"tcp", "udp"} if other.protocol == "both" else {other.protocol}
        if protos & other_protos:
            raise v.ValidationError(f"Port {st.listen_port} is already used by stream '{other.name}'")
    st.listen_address = str(v.ip(f.str("listen_address"))) if f.str("listen_address") else ""
    uid = f.int("upstream_id", None)
    if not uid or not s.get(Upstream, uid):
        raise v.ValidationError("Choose an upstream (the backend to forward to)")
    st.upstream_id = uid
    st.proxy_timeout = f.int("proxy_timeout", 600, 1, 604800, "Idle timeout") or 600
    st.connect_timeout = f.int("connect_timeout", 10, 1, 300, "Connect timeout") or 10
    st.proxy_protocol = f.bool("proxy_protocol")
    st.allow_cidrs = v.cidrs(f.str("allow_cidrs"))
    gp = f.int("geo_policy_id", None)
    st.geo_policy_id = gp if gp and s.get(GeoPolicy, gp) else None
    st.open_firewall = f.bool("open_firewall")
    st.enabled = f.bool("enabled")
    st.notes = f.raw("notes")[:4000] or None


@router.get("/streams")
def stream_list(request: Request):
    core.require(request)
    s = request.state.db
    streams = list(s.execute(select(Stream).order_by(Stream.listen_port)).scalars())
    return core.render(request, "streams.html", streams=streams)


@router.get("/streams/new")
def stream_new(request: Request):
    core.require(request, "operator")
    st = Stream(name="", protocol="tcp", listen_address="", listen_port=None, proxy_timeout=600,
                connect_timeout=10, proxy_protocol=False, allow_cidrs=[], open_firewall=True, enabled=True)
    return core.render(request, "stream_form.html", st=st, new=True, error=None, **_choices(request.state.db))


@router.post("/streams/new")
async def stream_create(request: Request):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    st = Stream()
    try:
        _apply(s, f, st)
    except v.ValidationError as exc:
        return core.render(request, "stream_form.html", st=st, new=True, error=str(exc), form=f, **_choices(s))
    s.add(st)
    core.changed(request)
    core.audit(request, "stream.create", st.name, {"port": st.listen_port, "protocol": st.protocol})
    core.flash(request, f"Stream '{st.name}' created. Applying will open {st.protocol}/{st.listen_port} "
                        "in nginx, SELinux and the firewall.", "success")
    return core.redirect("/streams")


@router.get("/streams/{sid}")
def stream_edit(request: Request, sid: int):
    core.require(request)
    s = request.state.db
    st = s.get(Stream, sid)
    if st is None:
        return core.redirect("/streams")
    return core.render(request, "stream_form.html", st=st, new=False, error=None, **_choices(s))


@router.post("/streams/{sid}")
async def stream_update(request: Request, sid: int):
    core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    st = s.get(Stream, sid)
    if st is None:
        return core.redirect("/streams")
    try:
        _apply(s, f, st)
    except v.ValidationError as exc:
        s.rollback()
        st = s.get(Stream, sid)
        return core.render(request, "stream_form.html", st=st, new=False, error=str(exc), form=f, **_choices(s))
    core.changed(request)
    core.audit(request, "stream.update", st.name)
    core.flash(request, f"Stream '{st.name}' saved (pending apply).", "success")
    return core.redirect("/streams")


@router.post("/streams/{sid}/delete")
async def stream_delete(request: Request, sid: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    st = s.get(Stream, sid)
    if st:
        core.audit(request, "stream.delete", st.name)
        s.delete(st)
        core.changed(request)
        core.flash(request, f"Stream '{st.name}' deleted (pending apply).", "success")
    return core.redirect("/streams")
