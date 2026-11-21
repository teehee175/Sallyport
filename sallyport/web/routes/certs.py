from __future__ import annotations

import json
import re

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from ... import security
from ... import validate as v
from ...agent import client as agent
from ...db.models import Certificate, DnsProvider, Host, Job
from .. import core

router = APIRouter()

KINDS = {
    "acme_dns": "Let's Encrypt — DNS-01 (Cloudflare / Route 53, wildcards OK)",
    "acme_http": "Let's Encrypt — HTTP-01 (domain must point here on :80)",
    "existing": "Existing files on this server",
    "selfsigned": "Self-signed",
}


def _apply(s, f: core.Form, c: Certificate) -> None:
    c.name = v.name(f.str("name"), "Certificate name")
    with s.no_autoflush:
        clash = s.execute(select(Certificate).where(Certificate.name == c.name,
                                                    Certificate.id != (c.id or 0))).scalar_one_or_none()
    if clash:
        raise v.ValidationError(f"A certificate named {c.name} already exists")
    c.kind = f.str("kind") if f.str("kind") in KINDS else "acme_dns"
    c.domains = v.domains(f.str("domains"), allow_wildcard=c.kind in ("acme_dns", "selfsigned"))
    if c.kind != "existing" and not c.domains:
        raise v.ValidationError("Enter at least one domain")
    c.key_type = "rsa" if f.str("key_type") == "rsa" else "ecdsa"
    c.staging = f.bool("staging")
    c.auto_renew = f.bool("auto_renew")
    pid = f.int("dns_provider_id", None)
    c.dns_provider_id = pid if c.kind == "acme_dns" and pid and s.get(DnsProvider, pid) else None
    if c.kind == "acme_dns" and not c.dns_provider_id:
        raise v.ValidationError("DNS-01 certificates need a DNS provider")
    if c.kind == "existing":
        c.cert_path = f.str("cert_path")
        c.key_path = f.str("key_path")
        if not (c.cert_path.startswith("/") and c.key_path.startswith("/")):
            raise v.ValidationError("Enter absolute paths to the certificate (fullchain) and key")
    else:
        c.cert_path = c.key_path = None


@router.get("/certs")
def cert_list(request: Request):
    core.require(request)
    s = request.state.db
    certs = list(s.execute(select(Certificate).order_by(Certificate.name)).scalars())
    used = {}
    for h in s.execute(select(Host)).scalars():
        if h.certificate_id:
            used.setdefault(h.certificate_id, []).append(h)
    admin_cert = core.cached_settings().get("admin.fqdn_cert_id")
    jobs = {}
    for j in s.execute(select(Job).where(Job.kind.in_(("cert.issue", "cert.renew"))).order_by(Job.id.desc()).limit(200)).scalars():
        jobs.setdefault(j.ref_id, j)
    return core.render(request, "certs.html", certs=certs, used=used, admin_cert=admin_cert, jobs=jobs, kinds=KINDS)


@router.get("/certs/new")
def cert_new(request: Request):
    core.require(request, "operator")
    s = request.state.db
    c = Certificate(name="", kind="acme_dns", domains=[], key_type="ecdsa", staging=False, auto_renew=True)
    providers = list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars())
    return core.render(request, "cert_form.html", c=c, new=True, error=None, providers=providers, kinds=KINDS,
                       found=None)


@router.post("/certs/new")
async def cert_create(request: Request):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    c = Certificate()
    try:
        _apply(s, f, c)
        if c.kind == "existing":
            info = await run_in_threadpool(agent.call, "cert.inspect",
                                           {"cert_path": c.cert_path, "key_path": c.key_path}, ctx.user.username, 30)
            if not c.domains:
                c.domains = info.get("sans", [])
    except (v.ValidationError, agent.AgentError) as exc:
        providers = list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars())
        return core.render(request, "cert_form.html", c=c, new=True, error=str(exc), form=f, providers=providers,
                           kinds=KINDS, found=None)
    s.add(c)
    s.flush()
    core.audit(request, "cert.create", c.name, {"kind": c.kind, "domains": c.domains})
    s.commit()
    return await _issue(request, ctx, c, "created")


async def _issue(request: Request, ctx, c: Certificate, verb: str):
    try:
        res = await run_in_threadpool(agent.call, "cert.issue", {"cert_id": c.id}, ctx.user.username, 30)
    except agent.AgentError as exc:
        core.flash(request, f"Certificate {verb}, but issuance could not start: {exc}", "error")
        return core.redirect("/certs")
    core.flash(request, f"Certificate '{c.name}' {verb}; issuing now.", "info")
    return core.redirect(f"/jobs/{res['job_id']}?back=/certs")


@router.get("/certs/import")
async def cert_import_page(request: Request):
    ctx = core.require(request, "operator")
    try:
        found = await run_in_threadpool(agent.call, "cert.scan_letsencrypt", None, ctx.user.username, 30)
        err = None
    except agent.AgentError as exc:
        found, err = [], str(exc)
    existing = {c.cert_path for c in request.state.db.execute(select(Certificate)).scalars()}
    return core.render(request, "cert_import.html", found=found, existing=existing, error=err)


@router.post("/certs/import")
async def cert_import(request: Request):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    cert_path, key_path = f.str("cert_path"), f.str("key_path")
    try:
        info = await run_in_threadpool(agent.call, "cert.inspect", {"cert_path": cert_path, "key_path": key_path},
                                       ctx.user.username, 30)
    except agent.AgentError as exc:
        core.flash(request, f"Cannot import: {exc}", "error")
        return core.redirect("/certs/import")
    base = re.sub(r"[^A-Za-z0-9 _.-]+", "-", f.str("name") or "imported")[:56] or "imported"
    name, n = base, 1
    while s.execute(select(Certificate).where(Certificate.name == name)).scalar_one_or_none():
        n += 1
        name = f"{base}-{n}"
    c = Certificate(name=name, kind="existing", domains=info.get("sans", []), cert_path=cert_path,
                    key_path=key_path, status="valid", auto_renew=False)
    s.add(c)
    s.flush()
    core.audit(request, "cert.import", name, {"path": cert_path})
    s.commit()
    return await _issue(request, ctx, c, "imported")


@router.get("/certs/{cid}")
def cert_edit(request: Request, cid: int):
    core.require(request)
    s = request.state.db
    c = s.get(Certificate, cid)
    if c is None:
        return core.redirect("/certs")
    providers = list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars())
    return core.render(request, "cert_form.html", c=c, new=False, error=None, providers=providers, kinds=KINDS,
                       found=None)


@router.post("/certs/{cid}")
async def cert_update(request: Request, cid: int):
    ctx = core.require(request, "operator")
    f = await core.form(request)
    s = request.state.db
    c = s.get(Certificate, cid)
    if c is None:
        return core.redirect("/certs")
    try:
        _apply(s, f, c)
    except v.ValidationError as exc:
        s.rollback()
        c = s.get(Certificate, cid)
        providers = list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars())
        return core.render(request, "cert_form.html", c=c, new=False, error=str(exc), form=f, providers=providers,
                           kinds=KINDS, found=None)
    core.audit(request, "cert.update", c.name)
    s.commit()
    if f.bool("reissue"):
        return await _issue(request, ctx, c, "saved")
    core.flash(request, "Certificate saved.", "success")
    return core.redirect("/certs")


@router.post("/certs/{cid}/issue")
async def cert_issue(request: Request, cid: int):
    ctx = core.require(request, "operator")
    await core.form(request)
    c = request.state.db.get(Certificate, cid)
    if c is None:
        return core.redirect("/certs")
    core.audit(request, "cert.issue", c.name)
    return await _issue(request, ctx, c, "queued")


@router.post("/certs/{cid}/delete")
async def cert_delete(request: Request, cid: int):
    core.require(request, "operator")
    await core.form(request)
    s = request.state.db
    c = s.get(Certificate, cid)
    if c is None:
        return core.redirect("/certs")
    users = [h.name for h in s.execute(select(Host).where(Host.certificate_id == cid)).scalars()]
    if users or core.cached_settings().get("admin.fqdn_cert_id") == cid:
        core.flash(request, f"Certificate is in use ({', '.join(users) or 'admin panel'}); detach it first.", "error")
        return core.redirect("/certs")
    core.audit(request, "cert.delete", c.name)
    s.delete(c)
    core.flash(request, f"Certificate '{c.name}' removed from Sallyport (files are kept on disk).", "success")
    return core.redirect("/certs")


def _provider_creds(f: core.Form, kind: str) -> tuple:
    """Returns (json_credentials or None to keep existing, hint)."""
    if kind == "cloudflare":
        token = f.str("cf_token")
        email, key = f.str("cf_email"), f.str("cf_key")
        if token:
            return json.dumps({"api_token": token}), f"API token …{token[-4:]}"
        if email and key:
            return json.dumps({"email": email, "api_key": key}), f"Global key for {email}"
        return None, None
    mode = "ambient" if f.str("aws_mode") == "ambient" else "keys"
    if mode == "ambient":
        return json.dumps({"mode": "ambient"}), "Instance/root AWS credentials"
    akid, secret = f.str("aws_key_id"), f.str("aws_secret")
    if akid and secret:
        creds = {"mode": "keys", "access_key_id": akid, "secret_access_key": secret}
        if f.str("aws_session_token"):
            creds["session_token"] = f.str("aws_session_token")
        return json.dumps(creds), f"Access key {akid[:4]}…{akid[-4:]}"
    return None, None


@router.get("/dns")
def dns_list(request: Request):
    core.require(request, "admin")
    s = request.state.db
    providers = list(s.execute(select(DnsProvider).order_by(DnsProvider.name)).scalars())
    usage = {}
    for c in s.execute(select(Certificate)).scalars():
        if c.dns_provider_id:
            usage[c.dns_provider_id] = usage.get(c.dns_provider_id, 0) + 1
    return core.render(request, "dns.html", providers=providers, usage=usage)


@router.get("/dns/new")
def dns_new(request: Request):
    core.require(request, "admin")
    p = DnsProvider(name="", kind="cloudflare", propagation_seconds=30)
    return core.render(request, "dns_form.html", p=p, new=True, error=None)


@router.post("/dns/new")
async def dns_create(request: Request):
    core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    p = DnsProvider()
    try:
        p.name = v.name(f.str("name"), "Provider name")
        p.kind = "route53" if f.str("kind") == "route53" else "cloudflare"
        p.propagation_seconds = f.int("propagation_seconds", 30, 5, 600, "Propagation wait") or 30
        creds, hint = _provider_creds(f, p.kind)
        if not creds:
            raise v.ValidationError("Enter the provider credentials")
        if s.execute(select(DnsProvider).where(DnsProvider.name == p.name)).scalar_one_or_none():
            raise v.ValidationError(f"A provider named {p.name} already exists")
    except v.ValidationError as exc:
        return core.render(request, "dns_form.html", p=p, new=True, error=str(exc), form=f)
    p.credentials_sealed = security.seal(creds)
    p.hint = hint
    s.add(p)
    s.flush()
    core.audit(request, "dns.create", p.name, {"kind": p.kind})
    core.flash(request, f"DNS provider '{p.name}' saved. Credentials are sealed: only the agent can read them.",
               "success")
    return core.redirect(f"/dns/{p.id}")


@router.get("/dns/{pid}")
def dns_edit(request: Request, pid: int):
    core.require(request, "admin")
    p = request.state.db.get(DnsProvider, pid)
    if p is None:
        return core.redirect("/dns")
    return core.render(request, "dns_form.html", p=p, new=False, error=None)


@router.post("/dns/{pid}")
async def dns_update(request: Request, pid: int):
    core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    p = s.get(DnsProvider, pid)
    if p is None:
        return core.redirect("/dns")
    try:
        p.name = v.name(f.str("name"), "Provider name")
        p.propagation_seconds = f.int("propagation_seconds", 30, 5, 600, "Propagation wait") or 30
        creds, hint = _provider_creds(f, p.kind)
    except v.ValidationError as exc:
        return core.render(request, "dns_form.html", p=p, new=False, error=str(exc), form=f)
    if creds:
        p.credentials_sealed = security.seal(creds)
        p.hint = hint
    core.audit(request, "dns.update", p.name, {"credentials_changed": bool(creds)})
    core.flash(request, "Provider saved.", "success")
    return core.redirect(f"/dns/{p.id}")


@router.post("/dns/{pid}/test")
async def dns_test(request: Request, pid: int):
    ctx = core.require(request, "admin")
    await core.form(request)
    try:
        res = await run_in_threadpool(agent.call, "dns.test", {"provider_id": pid}, ctx.user.username, 60)
        zones = ", ".join(res.get("zones") or []) or "(no zones visible)"
        core.flash(request, f"Credentials work. Zones: {zones}", "success")
    except agent.AgentError as exc:
        core.flash(request, f"Test failed: {exc}", "error")
    return core.redirect(f"/dns/{pid}")


@router.post("/dns/{pid}/delete")
async def dns_delete(request: Request, pid: int):
    core.require(request, "admin")
    await core.form(request)
    s = request.state.db
    p = s.get(DnsProvider, pid)
    if p is None:
        return core.redirect("/dns")
    if s.execute(select(Certificate).where(Certificate.dns_provider_id == pid)).first():
        core.flash(request, "Provider is used by certificates; reassign them first.", "error")
        return core.redirect(f"/dns/{pid}")
    core.audit(request, "dns.delete", p.name)
    s.delete(p)
    core.flash(request, "Provider deleted.", "success")
    return core.redirect("/dns")
