"""Cloudflare Tunnel: token mode (routes set in the dashboard) or api mode (Sallyport pushes ingress and DNS).

The local cloudflared unit runs as a DynamicUser and gets the token via LoadCredential, never the environment.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import socket
import time
from typing import Callable, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from .. import db, paths, security
from .. import settings as settings_mod
from .. import validate as v
from ..db.models import DnsProvider, Host
from . import system

log = logging.getLogger("sallyport.agent.tunnel")

API = "https://api.cloudflare.com/client/v4"
SERVICE = f"http://127.0.0.1:{paths.TUNNEL_PORT}"
DNS_COMMENT = "managed by Sallyport (Cloudflare Tunnel)"


class TunnelError(Exception):
    pass


def cloudflared_version() -> Optional[str]:
    if not os.path.exists(paths.CLOUDFLARED_BIN):
        return None
    r = system.run([paths.CLOUDFLARED_BIN, "--version"], timeout=15)
    return r.out.splitlines()[0].strip() if r.ok and r.out else "unknown version"


def ready() -> dict:
    """cloudflared's own readiness endpoint (registered edge connections)."""
    import requests

    try:
        r = requests.get(f"http://{paths.CLOUDFLARED_METRICS}/ready", timeout=2)
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        return {"ready": r.status_code == 200, "connections": int(data.get("readyConnections") or 0)}
    except Exception:
        return {"ready": False, "connections": 0}


EDGE_HOSTS = ("region1.v2.argotunnel.com", "region2.v2.argotunnel.com")
_edge_cache: dict = {}


def edge_reachable() -> bool:
    """cloudflared needs outbound TCP/UDP 7844 to Cloudflare; many routers block it. Cached 60s."""
    if time.time() - _edge_cache.get("ts", 0) < 60:
        return bool(_edge_cache.get("ok"))
    ok = False
    for host in EDGE_HOSTS:
        # One address per region: create_connection would try all ~10 and take a minute if blocked.
        try:
            family, kind, proto, _, addr = socket.getaddrinfo(host, 7844, socket.AF_INET, socket.SOCK_STREAM)[0]
            with socket.socket(family, kind, proto) as sock:
                sock.settimeout(2.5)
                sock.connect(addr)
            ok = True
            break
        except OSError:
            continue
    _edge_cache.update(ts=time.time(), ok=ok)
    return ok


def token_tunnel_id(token: str) -> str:
    """A tunnel token is base64 JSON {"a": account, "t": tunnel id, "s": secret}."""
    try:
        raw = token.strip()
        data = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
        return str(data.get("t") or "")
    except Exception:
        raise TunnelError("that does not look like a Cloudflare Tunnel token "
                          "(copy only the long string after --token)") from None


_cf_cache: dict = {}


def cloudflare_status(st: dict) -> Optional[str]:
    """API mode: the tunnel's health as Cloudflare sees it, wherever cloudflared runs. Cached 30s."""
    tid, account = st.get("tunnel.tunnel_id"), st.get("tunnel.account_id")
    if not tid or not account:
        return None
    if time.time() - _cf_cache.get("ts", 0) < 30:
        return _cf_cache.get("status")
    try:
        with db.scope() as s:
            creds = _provider_creds(s, st.get("tunnel.provider_id"))
        result = Cloudflare(creds).call("GET", f"/accounts/{account}/cfd_tunnel/{tid}") or {}
        state = result.get("status")
    except (TunnelError, OSError):
        state = None
    _cf_cache.update(ts=time.time(), status=state)
    return state


def status() -> dict:
    with db.scope() as s:
        st = settings_mod.get_all(s)
    unit = paths.CLOUDFLARED_UNIT
    active = system.run(["systemctl", "is-active", unit]).out.strip() or "unknown"
    mode = st.get("tunnel.mode")
    local = st.get("tunnel.location") != "remote"
    return {
        "mode": mode,
        "location": "local" if local else "remote",
        "installed": cloudflared_version(),
        "service": active,
        "enabled": system.run(["systemctl", "is-enabled", "--quiet", unit]).ok,
        "token_present": paths.CLOUDFLARED_TOKEN.exists(),
        "tunnel_id": st.get("tunnel.tunnel_id") or "",
        "last_sync": st.get("tunnel.last_sync"),
        # Only meaningful when cloudflared runs on this server.
        "edge_reachable": edge_reachable() if local and mode != "off" else None,
        "cf_status": cloudflare_status(st) if mode == "api" else None,
        **ready(),
    }


def _tunnel_hosts(s) -> List[Tuple[str, Host]]:
    """(domain, host) for every enabled host served through the tunnel."""
    out: List[Tuple[str, Host]] = []
    seen = set()
    hosts = s.execute(select(Host).options(selectinload(Host.locations)).order_by(Host.id)).scalars()
    for h in hosts:
        if not (h.enabled and h.tunnel and h.tls_mode in ("terminate", "none")):
            continue
        try:
            domains = v.domains(h.domains or [])
        except v.ValidationError:
            continue
        for d in domains:
            if d not in seen:
                seen.add(d)
                out.append((d, h))
    return out


def routes(s) -> List[Tuple[str, str]]:
    """(domain, host name) for every enabled host served through the tunnel."""
    return [(d, h.name) for d, h in _tunnel_hosts(s)]


def _write_token(token: str) -> None:
    d = paths.CLOUDFLARED_TOKEN.parent
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    tmp = d / ".token.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token.strip() + "\n")
    os.replace(tmp, paths.CLOUDFLARED_TOKEN)


def _start(log_fn: Callable[[str], None]) -> bool:
    unit = paths.CLOUDFLARED_UNIT
    system.run(["systemctl", "daemon-reload"])
    r = system.run(["systemctl", "enable", unit])
    if not r.ok:
        raise TunnelError(f"could not enable {unit}: {r.out}")
    r = system.run(["systemctl", "restart", unit], timeout=60)
    if not r.ok:
        raise TunnelError(f"{unit} failed to start: {r.out}\n"
                          f"{system.run(['journalctl', '-u', unit, '-n', '20', '--no-pager']).out}")
    log_fn(f"{unit} started; waiting for edge connections…")
    for _ in range(30):
        state = ready()
        if state["ready"]:
            log_fn(f"cloudflared is connected to Cloudflare ({state['connections']} edge connections)")
            return True
        time.sleep(1)
    if not edge_reachable():
        log_fn("cloudflared can't reach Cloudflare on port 7844: allow outbound TCP and UDP 7844 on your "
               "router/firewall (this host's own firewall already allows it)")
    else:
        log_fn("cloudflared started but has no edge connection yet; check the token and the tunnel in Cloudflare")
    log_fn(system.run(["journalctl", "-u", unit, "-n", "15", "--no-pager"]).out)
    return False


def _stop(log_fn: Callable[[str], None]) -> None:
    system.run(["systemctl", "disable", "--now", paths.CLOUDFLARED_UNIT], timeout=60)
    try:
        paths.CLOUDFLARED_TOKEN.unlink()
    except FileNotFoundError:
        pass
    log_fn("local cloudflared stopped and its token removed")


class Cloudflare:
    def __init__(self, creds: dict, session=None):
        import requests

        self.http = session or requests.Session()
        if creds.get("api_token"):
            self.headers = {"Authorization": f"Bearer {creds['api_token']}"}
        elif creds.get("email") and creds.get("api_key"):
            self.headers = {"X-Auth-Email": creds["email"], "X-Auth-Key": creds["api_key"]}
        else:
            raise TunnelError("the selected DNS provider has no Cloudflare API credentials")

    def call(self, method: str, path: str, **kw):
        r = self.http.request(method, API + path, headers=self.headers, timeout=30, **kw)
        try:
            body = r.json()
        except ValueError:
            raise TunnelError(f"Cloudflare API {method} {path}: HTTP {r.status_code}") from None
        if not body.get("success", False):
            errs = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in body.get("errors") or []) or f"HTTP {r.status_code}"
            raise TunnelError(f"Cloudflare API {method} {path}: {errs}")
        return body.get("result")

    def paged(self, path: str, params: Optional[dict] = None) -> list:
        out, page = [], 1
        while True:
            p = dict(params or {}, page=page, per_page=50)
            r = self.http.request("GET", API + path, headers=self.headers, params=p, timeout=30)
            body = r.json()
            if not body.get("success", False):
                raise TunnelError(f"Cloudflare API GET {path}: {body.get('errors')}")
            out += body.get("result") or []
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return out
            page += 1


def _provider_creds(s, provider_id) -> dict:
    p = s.get(DnsProvider, provider_id) if provider_id else None
    if p is None or p.kind != "cloudflare":
        raise TunnelError("choose a Cloudflare DNS provider for automatic tunnel management")
    try:
        return json.loads(security.unseal(p.credentials_sealed))
    except Exception:
        raise TunnelError("the provider's credentials cannot be decrypted") from None


def ensure_tunnel(cf: Cloudflare, account: str, name: str, known_id: str,
                  log_fn: Callable[[str], None]) -> str:
    if known_id:
        try:
            t = cf.call("GET", f"/accounts/{account}/cfd_tunnel/{known_id}")
            if t and not t.get("deleted_at"):
                return known_id
        except TunnelError:
            pass
    found = cf.call("GET", f"/accounts/{account}/cfd_tunnel", params={"name": name, "is_deleted": "false"}) or []
    if found:
        t = found[0]
        if t.get("remote_config") is False or t.get("config_src") == "local":
            raise TunnelError(f"tunnel '{name}' exists but is locally managed; rename it or pick another name")
        log_fn(f"using existing tunnel '{name}' ({t['id']})")
        return t["id"]
    t = cf.call("POST", f"/accounts/{account}/cfd_tunnel", json={"name": name, "config_src": "cloudflare"})
    log_fn(f"created tunnel '{name}' ({t['id']})")
    return t["id"]


def ingress(domains: List[str], service: str = SERVICE, per_host: Optional[Dict[str, str]] = None) -> List[dict]:
    """Exact hostnames first (cloudflared matches in order), wildcards after, 404 catch-all last."""
    exact = [d for d in domains if not d.startswith("*.")]
    wild = [d for d in domains if d.startswith("*.")]
    targets = per_host or {}
    rules = [{"hostname": d, "service": targets.get(d, service), "originRequest": {}} for d in exact + wild]
    return rules + [{"service": "http_status:404"}]


def _zone_for(domain: str, zones: List[dict]) -> Optional[dict]:
    name = domain[2:] if domain.startswith("*.") else domain
    best = None
    for z in zones:
        zn = z["name"].lower()
        if name == zn or name.endswith("." + zn):
            if best is None or len(zn) > len(best["name"]):
                best = z
    return best


def sync_dns(cf: Cloudflare, tunnel_id: str, domains: List[str], replace: bool,
             log_fn: Callable[[str], None]) -> List[str]:
    """Give each tunnel domain a proxied CNAME to the tunnel and drop our stale ones. Returns warnings."""
    target = f"{tunnel_id}.cfargotunnel.com"
    warnings: List[str] = []
    zones = cf.paged("/zones")
    wanted = set(domains)
    for d in domains:
        zone = _zone_for(d, zones)
        if zone is None:
            warnings.append(f"{d}: no Cloudflare zone for it in this account; create the CNAME yourself "
                            f"({d} → {target}, proxied)")
            continue
        zid = zone["id"]
        recs = cf.call("GET", f"/zones/{zid}/dns_records", params={"name": d}) or []
        ours = [r for r in recs if r["type"] == "CNAME" and r["content"].lower() == target]
        others = [r for r in recs if r not in ours and r["type"] in ("A", "AAAA", "CNAME")]
        if ours:
            rec = ours[0]
            if not rec.get("proxied"):
                cf.call("PATCH", f"/zones/{zid}/dns_records/{rec['id']}", json={"proxied": True})
                log_fn(f"{d}: CNAME now proxied")
            else:
                log_fn(f"{d}: DNS already points at the tunnel")
            continue
        if others and not replace:
            existing = ", ".join(f"{r['type']} {r['content']}" for r in others)
            warnings.append(f"{d}: left existing {existing} in place (enable 'Replace existing DNS records' "
                            "to move it to the tunnel)")
            continue
        for r in others:
            cf.call("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
            log_fn(f"{d}: removed {r['type']} {r['content']}")
        cf.call("POST", f"/zones/{zid}/dns_records", json={
            "type": "CNAME", "name": d, "content": target, "proxied": True, "ttl": 1, "comment": DNS_COMMENT,
        })
        log_fn(f"{d}: created proxied CNAME → {target}")
    # Only records carrying DNS_COMMENT are ours to delete.
    for z in zones:
        stale = cf.call("GET", f"/zones/{z['id']}/dns_records", params={"type": "CNAME", "content": target}) or []
        for r in stale:
            if r["name"].lower() not in wanted and (r.get("comment") or "") == DNS_COMMENT:
                cf.call("DELETE", f"/zones/{z['id']}/dns_records/{r['id']}")
                log_fn(f"{r['name']}: removed tunnel CNAME (host no longer uses the tunnel)")
    return warnings


def _record_sync(ok: bool, messages: List[str], tunnel_id: Optional[str] = None) -> None:
    with db.scope() as s:
        settings_mod.put(s, "tunnel.last_sync", {
            "at": dt.datetime.now(dt.timezone.utc).isoformat(), "ok": ok, "messages": messages[-40:],
        })
        if tunnel_id is not None:
            settings_mod.put(s, "tunnel.tunnel_id", tunnel_id)


def sync(log_fn: Callable[[str], None] = log.info) -> bool:
    """API mode: push ingress rules and DNS for every tunnel-enabled host."""
    messages: List[str] = []

    def say(msg: str) -> None:
        messages.append(msg)
        log_fn(msg)

    with db.scope() as s:
        st = settings_mod.get_all(s)
        if st.get("tunnel.mode") != "api":
            log_fn("tunnel is not in automatic mode; nothing to sync")
            return True
        creds = _provider_creds(s, st.get("tunnel.provider_id"))
        targets = {d: settings_mod.tunnel_route_url(st, h.tls_mode, h.force_https) for d, h in _tunnel_hosts(s)}
    domains = list(targets)
    account = (st.get("tunnel.account_id") or "").strip()
    if not account:
        raise TunnelError("set the Cloudflare account ID")
    try:
        cf = Cloudflare(creds)
        tid = ensure_tunnel(cf, account, st.get("tunnel.name") or "sallyport", st.get("tunnel.tunnel_id") or "", say)
        cf.call("PUT", f"/accounts/{account}/cfd_tunnel/{tid}/configurations",
                json={"config": {"ingress": ingress(domains, per_host=targets)}})
        say(f"pushed {len(domains)} route(s) to the tunnel: " + (", ".join(domains) or "(none — catch-all only)"))
        warnings = sync_dns(cf, tid, domains, bool(st.get("tunnel.dns_replace")), say)
        for w in warnings:
            say(f"warning: {w}")
    except TunnelError as exc:
        say(f"ERROR: {exc}")
        _record_sync(False, messages)
        return False
    _record_sync(not warnings, messages, tunnel_id=tid)
    return True


def connector_token() -> str:
    """API mode: the token a connector on another machine needs. Root CLI only; never shown in the panel."""
    with db.scope() as s:
        st = settings_mod.get_all(s)
        if st.get("tunnel.mode") != "api" or not st.get("tunnel.tunnel_id"):
            raise TunnelError("the tunnel is not in automatic mode yet; save it on the Tunnel page first")
        creds = _provider_creds(s, st.get("tunnel.provider_id"))
    return str(Cloudflare(creds).call(
        "GET", f"/accounts/{st['tunnel.account_id']}/cfd_tunnel/{st['tunnel.tunnel_id']}/token"))


def configure(log_fn: Callable[[str], None] = log.info) -> bool:
    """Bring cloudflared in line with the settings (start, re-key or stop)."""
    with db.scope() as s:
        st = settings_mod.get_all(s)
    mode = st.get("tunnel.mode") or "off"
    if mode == "off":
        _stop(log_fn)
        _record_sync(True, ["tunnel turned off"])
        return True
    if st.get("tunnel.location") == "remote":
        _stop(log_fn)
        if mode == "api":
            return sync(log_fn)
        _record_sync(True, ["cloudflared runs on another machine; nothing to start here"])
        log_fn("cloudflared runs on another machine; nothing to start here")
        return True
    version = cloudflared_version()
    if not version:
        raise TunnelError("cloudflared is not installed. Run: sudo ./install.sh --with-cloudflared")
    log_fn(version)
    if mode == "token":
        sealed = st.get("tunnel.token_sealed")
        if not sealed:
            raise TunnelError("paste the tunnel token on the Tunnel page first")
        try:
            token = security.unseal(sealed)
        except Exception:
            raise TunnelError("the stored token cannot be decrypted; paste it again") from None
        tid = token_tunnel_id(token)
        _write_token(token)
        _record_sync(True, [f"token installed for tunnel {tid}"], tunnel_id=tid)
        log_fn(f"token installed for tunnel {tid}")
    else:
        if not sync(log_fn):
            return False
        with db.scope() as s:
            st = settings_mod.get_all(s)
            creds = _provider_creds(s, st.get("tunnel.provider_id"))
        cf = Cloudflare(creds)
        token = cf.call("GET", f"/accounts/{st['tunnel.account_id']}/cfd_tunnel/{st['tunnel.tunnel_id']}/token")
        _write_token(str(token))
        log_fn("tunnel token fetched from the Cloudflare API")
    return _start(log_fn)
