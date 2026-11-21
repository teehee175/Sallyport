from __future__ import annotations

import re

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import select

from ... import validate as v
from ...agent import client as agent
from ...db.models import Certificate, ConfigRevision, Host, Location, Upstream, UpstreamServer
from .. import core

router = APIRouter()


@router.get("/config")
def config_page(request: Request):
    core.require(request)
    s = request.state.db
    revs = list(s.execute(select(ConfigRevision).order_by(ConfigRevision.id.desc()).limit(30)).scalars())
    st = core.cached_settings(force=True)
    return core.render(request, "config.html", revisions=revs, generation=st.get("config.generation"),
                       applied=st.get("config.applied_generation"))


@router.get("/api/config/preview")
async def api_preview(request: Request):
    ctx = core.require(request)
    try:
        res = await run_in_threadpool(agent.call, "preview", None, ctx.user.username, 120)
    except agent.AgentError as exc:
        return JSONResponse({"ok": False, "error": str(exc)})
    if not ctx.can("admin"):
        # Rendered config contains the proxy secret and maintenance keys.
        res["diff"] = re.sub(r'(X-Sallyport-Proxy-Secret|\$arg_key =) "[^"]*"', r'\1 "••••"', res.get("diff", ""))
    return JSONResponse({"ok": True, **res})


@router.post("/config/apply")
async def config_apply(request: Request):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    summary = v.no_ctrl(f.str("summary"), "Summary", 500)
    try:
        res = await run_in_threadpool(agent.call, "apply", {"summary": summary}, ctx.user.username, 300)
    except agent.AgentError as exc:
        core.flash(request, f"Apply failed: {exc}", "error")
        return core.redirect("/config")
    core.audit(request, "config.apply", f"revision {res.get('revision')}", {"ok": res.get("ok"),
                                                                           "summary": summary})
    core.invalidate_settings()
    if res.get("ok"):
        core.flash(request, "Configuration applied and nginx reloaded.", "success")
    else:
        core.flash(request, "Apply failed; nginx is still running the previous configuration. See revision "
                            f"#{res.get('revision')} for details.", "error")
    return core.redirect(f"/config/revisions/{res.get('revision')}" if res.get("revision") else "/config")


@router.get("/config/revisions/{rid}")
def revision_page(request: Request, rid: int):
    ctx = core.require(request)
    rev = request.state.db.get(ConfigRevision, rid)
    if rev is None:
        return core.redirect("/config")
    files = dict(rev.files or {})
    if not ctx.can("admin"):
        files = {k: re.sub(r'(X-Sallyport-Proxy-Secret|\$arg_key =) "[^"]*"', r'\1 "••••"', val) for k, val in files.items()}
    return core.render(request, "revision.html", rev=rev, files=files)


@router.post("/config/revisions/{rid}/rollback")
async def revision_rollback(request: Request, rid: int):
    ctx = core.require(request, "admin")
    await core.form(request)
    try:
        res = await run_in_threadpool(agent.call, "rollback", {"revision_id": rid}, ctx.user.username, 300)
    except agent.AgentError as exc:
        core.flash(request, f"Rollback failed: {exc}", "error")
        return core.redirect(f"/config/revisions/{rid}")
    core.audit(request, "config.rollback", f"revision {rid}", {"ok": res.get("ok")})
    core.invalidate_settings()
    if res.get("ok"):
        core.flash(request, f"Live config restored to revision #{rid}. The database still holds your latest "
                            "settings — the next Apply re-renders them.", "warning")
    else:
        core.flash(request, f"Rollback failed: {res.get('output')}", "error")
    return core.redirect("/config")


@router.get("/config/legacy")
async def legacy_page(request: Request):
    ctx = core.require(request, "operator")
    try:
        entries = await run_in_threadpool(agent.call, "legacy.scan", None, ctx.user.username, 60)
        err = None
    except agent.AgentError as exc:
        entries, err = [], str(exc)
    managed = {}
    for h in request.state.db.execute(select(Host)).scalars():
        for d in h.domains or []:
            managed[d] = h
    return core.render(request, "legacy.html", entries=entries, error=err, managed=managed)


@router.get("/config/legacy/view")
async def legacy_view(request: Request):
    ctx = core.require(request, "admin")
    name = request.query_params.get("name", "")
    context = request.query_params.get("context", "")
    try:
        text = await run_in_threadpool(agent.call, "legacy.read", {"name": name, "context": context},
                                       ctx.user.username, 30)
    except agent.AgentError as exc:
        text = f"# error: {exc}"
    return core.render(request, "legacy_view.html", name=name, text=text or "# not found")


@router.post("/config/legacy/toggle")
async def legacy_toggle(request: Request):
    ctx = core.require(request, "admin")
    f = await core.form(request)
    args = {"name": f.str("name"), "context": f.str("context"), "enable": f.bool("enable")}
    try:
        msg = await run_in_threadpool(agent.call, "legacy.toggle", args, ctx.user.username, 120)
        core.flash(request, f"{msg}; nginx reloaded.", "success")
        core.audit(request, "legacy.toggle", args["name"], args)
    except agent.AgentError as exc:
        core.flash(request, str(exc), "error")
    return core.redirect("/config/legacy")


def _upstream_for(s, target: str, cache: dict) -> Upstream:
    """Create or reuse an upstream for a legacy proxy_pass target (scheme://host[:port])."""
    m = re.match(r"^(https?)://([^/$]+)", target)
    if not m:
        raise v.ValidationError(f"unsupported proxy_pass target {target!r}")
    scheme, hostport = m.group(1), m.group(2)
    key = f"{scheme}://{hostport}"
    if key in cache:
        return cache[key]
    mm = re.match(r"^\[([^\]]+)\](?::(\d+))?$", hostport)
    if mm:
        addr, port = mm.group(1), int(mm.group(2) or (443 if scheme == "https" else 80))
    elif ":" in hostport:
        addr, port = hostport.rsplit(":", 1)[0], int(hostport.rsplit(":", 1)[1])
    else:
        addr, port = hostport, 443 if scheme == "https" else 80
    for up in s.execute(select(Upstream)).scalars():
        if up.protocol == scheme and len(up.servers) == 1 and up.servers[0].address == addr and up.servers[0].port == port:
            cache[key] = up
            return up
    name = re.sub(r"[^a-z0-9_-]+", "-", f"{addr}-{port}".lower())[:44]
    base, n = name, 1
    while s.execute(select(Upstream).where(Upstream.name == name)).first():
        n += 1
        name = f"{base}-{n}"
    up = Upstream(name=name, protocol=scheme,
                  servers=[UpstreamServer(address=v.upstream_address(addr), port=v.port(port))])
    s.add(up)
    s.flush()
    cache[key] = up
    return up


@router.post("/config/legacy/import")
async def legacy_import(request: Request):
    """Create managed hosts from the plain proxy server blocks of a legacy file."""
    ctx = core.require(request, "admin")
    f = await core.form(request)
    name, context = f.str("name"), f.str("context")
    try:
        entries = await run_in_threadpool(agent.call, "legacy.scan", None, ctx.user.username, 60)
    except agent.AgentError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect("/config/legacy")
    entry = next((e for e in entries if e["name"] == name and e["context"] == context), None)
    if entry is None or context != "http":
        core.flash(request, "Only http legacy files can be imported.", "error")
        return core.redirect("/config/legacy")
    s = request.state.db
    created, notes, cache = [], [], {}
    certs_by_path = {c.cert_path: c for c in s.execute(select(Certificate)).scalars() if c.cert_path}
    taken = {d for h in s.execute(select(Host)).scalars() for d in (h.domains or [])}
    for srv in entry["servers"]:
        names = [n for n in srv["server_name"] if n not in ("_", "")]
        tls = any(l.get("ssl") for l in srv["listen"]) or bool(srv.get("ssl_certificate"))
        locs = [l for l in srv["locations"] if l.get("proxy_pass")]
        if not names or not locs:
            continue  # redirect-only and static servers: covered by force_https, or skipped
        try:
            domains = v.domains(names)
        except v.ValidationError as exc:
            notes.append(str(exc))
            continue
        if set(domains) & taken:
            notes.append(f"{', '.join(domains)}: already managed; skipped")
            continue
        h = Host(name=domains[0][:128], domains=domains, enabled=False,
                 tls_mode="terminate" if tls else "none", force_https=tls, hsts=tls, geo_mode="inherit",
                 probe_shield=True, security_headers=True, bot_block_scanners=True, allow_cidrs=[], deny_cidrs=[],
                 response_headers={}, maintenance={}, rate_limit_burst=50,
                 notes=f"Imported from {entry['path']} by {ctx.user.username}. Review, enable, apply, then disable "
                       "the legacy file.")
        if tls and srv.get("ssl_certificate"):
            path = srv["ssl_certificate"]
            cert = certs_by_path.get(path)
            if cert is None:
                key = srv.get("ssl_certificate_key") or ""
                cname = re.sub(r"[^A-Za-z0-9 _.-]+", "-", path.split("/")[-2] if "/" in path else path)[:56]
                base, n = cname, 1
                while s.execute(select(Certificate).where(Certificate.name == cname)).first():
                    n += 1
                    cname = f"{base}-{n}"
                cert = Certificate(name=cname, kind="existing", domains=domains, cert_path=path, key_path=key,
                                   status="pending", auto_renew=False)
                s.add(cert)
                s.flush()
                certs_by_path[path] = cert
            h.certificate_id = cert.id
        s.add(h)
        s.flush()
        for i, l in enumerate(locs):
            raw_path = l["path"]
            mt, path = "prefix", raw_path
            if raw_path.startswith("= "):
                mt, path = "exact", raw_path[2:].strip()
            elif raw_path.startswith("~* "):
                mt, path = "iregex", raw_path[3:].strip()
            elif raw_path.startswith("~ "):
                mt, path = "regex", raw_path[2:].strip()
            elif raw_path.startswith("^~ "):
                path = raw_path[3:].strip()
            try:
                up = _upstream_for(s, l["proxy_pass"], cache)
                path = v.location_path(path, mt)
            except (v.ValidationError, ValueError) as exc:
                notes.append(f"{h.name} {raw_path}: {exc}")
                continue
            unsupported = sorted(set(l["directives"]) - {"proxy_pass", "proxy_set_header", "proxy_http_version",
                                                         "include", "proxy_read_timeout", "proxy_connect_timeout",
                                                         "proxy_send_timeout", "client_max_body_size"})
            if unsupported:
                notes.append(f"{h.name} {raw_path}: not imported: {', '.join(unsupported)}")
            s.add(Location(host_id=h.id, path=path, match_type=mt, action="proxy", upstream_id=up.id,
                           websocket=True, preserve_host=True, sort_order=100 + i, enabled=True,
                           request_headers={}, response_headers={}, allow_cidrs=[]))
        if srv.get("includes"):
            notes.append(f"{h.name}: includes not imported ({', '.join(srv['includes'])}) — recreate them with "
                         "host options (e.g. maintenance gate)")
        created.append(h.name)
        taken.update(domains)
    if created:
        core.changed(request)
    core.audit(request, "legacy.import", name, {"hosts": created, "notes": notes})
    core.flash(request, (f"Imported {len(created)} host(s) as disabled drafts: {', '.join(created)}. "
                         if created else "Nothing importable found. ") + (" ".join(notes[:8])),
               "success" if created else "warning")
    return core.redirect("/hosts")
