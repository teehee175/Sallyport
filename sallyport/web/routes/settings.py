from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from ... import geo, settings as settings_mod
from ... import validate as v
from ...agent import client as agent
from ...db.models import Certificate, GeoPolicy
from .. import core

router = APIRouter()

# Keys whose change requires an nginx re-render.
NGINX_KEYS = {
    "admin.listen_ip", "admin.port", "admin.allowed_cidrs", "admin.fqdn", "admin.fqdn_cert_id",
    "catchall.http", "catchall.redirect_url", "catchall.https", "mux.enabled", "general.ipv6",
    "geo.enabled", "geo.default_policy_id", "geo.ipv6", "nginx.worker_connections", "nginx.client_max_body_size",
    "nginx.legacy_access_log", "nginx.include_legacy", "nginx.http2", "firewall.manage", "firewall.zone",
}


@router.get("/settings")
def settings_page(request: Request):
    core.require(request, "admin")
    s = request.state.db
    return core.render(
        request, "settings.html", st=core.cached_settings(force=True), my_ip=core.client_ip(request),
        certs=list(s.execute(select(Certificate).order_by(Certificate.name)).scalars()),
        policies=list(s.execute(select(GeoPolicy).order_by(GeoPolicy.name)).scalars()),
        geo_meta=geo.meta(), geo_ok=geo.available(), attribution=geo.ATTRIBUTION,
    )


def _parse(s, f: core.Form, section: str, my_ip: str) -> dict:
    if section == "admin":
        cidrs = v.cidrs(f.str("allowed_cidrs"))
        if not v.ip_in_cidrs(my_ip, cidrs) and not f.bool("confirm_lockout"):
            raise v.ValidationError(f"Your address {my_ip} is not in the new allowlist; you would lock yourself "
                                    "out. Add it, or tick the confirmation box.")
        fqdn = v.domain(f.str("fqdn"), allow_wildcard=False) if f.str("fqdn") else ""
        cert_id = f.int("fqdn_cert_id", None)
        if fqdn and not (cert_id and s.get(Certificate, cert_id)):
            raise v.ValidationError("Choose a certificate for the admin FQDN")
        return {
            "admin.allowed_cidrs": cidrs,
            "admin.listen_ip": str(v.ip(f.str("listen_ip"))) if f.str("listen_ip") else "",
            "admin.port": v.port(f.str("port") or 8443, "Admin port"),
            "admin.fqdn": fqdn,
            "admin.fqdn_cert_id": cert_id if fqdn else None,
        }
    if section == "edge":
        http = f.str("catchall_http") if f.str("catchall_http") in ("444", "403", "404", "redirect") else "444"
        url = v.redirect_url(f.str("catchall_redirect_url")) if http == "redirect" else ""
        return {
            "catchall.http": http,
            "catchall.redirect_url": url,
            "catchall.https": "selfsigned" if f.str("catchall_https") == "selfsigned" else "reject",
            "mux.enabled": f.bool("mux_enabled"),
            "general.ipv6": f.bool("ipv6"),
            "general.server_ip": str(v.ip(f.str("server_ip"))) if f.str("server_ip") else "",
        }
    if section == "acme":
        email = f.str("email")
        if email and ("@" not in email or len(email) > 254 or any(c in email for c in " <>\"'")):
            raise v.ValidationError("Enter a valid e-mail address")
        return {"acme.email": email, "acme.staging": f.bool("staging")}
    if section == "geo":
        pid = f.int("default_policy_id", None)
        return {
            "geo.enabled": f.bool("enabled"),
            "geo.city": f.bool("city"),
            "geo.ipv6": f.bool("ipv6"),
            "geo.default_policy_id": pid if pid and s.get(GeoPolicy, pid) else None,
        }
    if section == "logs":
        proto = "tcp" if f.str("syslog_proto") == "tcp" else "udp"
        host = f.str("syslog_host")
        if host:
            try:
                host = str(v.ip(host))
            except v.ValidationError:
                host = v.hostname(host)
        return {
            "logs.retention_days": f.int("retention_days", 30, 1, 3650, "Retention"),
            "logs.store_query": f.bool("store_query"),
            "logs.hidden_cidrs": v.cidrs(f.str("hidden_cidrs")),
            "logs.syslog_enabled": f.bool("syslog_enabled") and bool(host),
            "logs.syslog_host": host,
            "logs.syslog_port": v.port(f.str("syslog_port") or 514, "Syslog port"),
            "logs.syslog_proto": proto,
        }
    if section == "nginx":
        return {
            "nginx.worker_connections": f.int("worker_connections", 4096, 512, 65535, "Worker connections"),
            "nginx.client_max_body_size": v.size(f.str("client_max_body_size")) or "100m",
            "nginx.http2": f.bool("http2"),
            "nginx.include_legacy": f.bool("include_legacy"),
            "nginx.legacy_access_log": f.bool("legacy_access_log"),
            "firewall.manage": f.bool("firewall_manage"),
            "firewall.zone": v.slug(f.str("firewall_zone"), "Zone") if f.str("firewall_zone") else "",
        }
    if section == "security":
        return {
            "security.session_hours": f.int("session_hours", 12, 1, 720, "Session lifetime"),
            "security.idle_minutes": f.int("idle_minutes", 60, 5, 10080, "Idle timeout"),
            "security.login_max_attempts": f.int("login_max_attempts", 5, 3, 100, "Max attempts"),
            "security.lockout_minutes": f.int("lockout_minutes", 15, 1, 10080, "Lockout"),
            "security.require_mfa": f.bool("require_mfa"),
        }
    raise v.ValidationError("unknown settings section")


@router.post("/settings/{section}")
async def settings_save(request: Request, section: str):
    ctx = core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    try:
        values = _parse(s, f, section, core.client_ip(request))
    except v.ValidationError as exc:
        core.flash(request, str(exc), "error")
        return core.redirect(f"/settings#{section}")
    if section == "security" and values.get("security.require_mfa") and not ctx.user.totp_enabled:
        core.flash(request, "Enable MFA on your own account before requiring it for everyone.", "error")
        return core.redirect("/settings#security")
    current = settings_mod.get_all(s)
    changed_keys = [k for k, val in values.items() if current.get(k) != val]
    for k in changed_keys:
        settings_mod.put(s, k, values[k])
    if any(k in NGINX_KEYS for k in changed_keys):
        core.changed(request)
    core.audit(request, f"settings.{section}", "", {k: values[k] for k in changed_keys})
    core.invalidate_settings()
    msg = "Settings saved."
    if any(k in NGINX_KEYS for k in changed_keys):
        msg += " Review & apply to update nginx."
    if "mux.enabled" in changed_keys:
        msg += " Enabling/disabling TLS passthrough restarts nginx on apply."
    if section == "geo" and ("geo.ipv6" in changed_keys or "geo.city" in changed_keys):
        msg += " Run 'Update geo databases' to rebuild the tables."
    core.flash(request, msg, "success")
    return core.redirect(f"/settings#{section}")


@router.post("/settings/geo/update")
async def geo_update(request: Request):
    ctx = core.require(request, "admin")
    await core.form(request)
    try:
        res = await run_in_threadpool(agent.call, "geo.update", None, ctx.user.username, 30)
    except agent.AgentError as exc:
        core.flash(request, f"Could not start the update: {exc}", "error")
        return core.redirect("/settings#geo")
    core.audit(request, "geo.update", "")
    return core.redirect(f"/jobs/{res['job_id']}?back=/settings%23geo")
