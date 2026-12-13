"""Create upstreams and proxy hosts in Sallyport, and point Cloudflare tunnel hostnames at them."""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Literal, Optional

import requests
from sqlalchemy import select

from .. import db
from .. import settings as settings_mod
from .. import validate as v
from ..db.models import Host, Location, Upstream, UpstreamServer
from . import config
from .common import audit
from .edge import _CF_API, _cf_token
from .protocol import ToolError, tool

TIMEOUT = 20
# Host fields copied from the template host so new hosts get the same protection.
COPY_FIELDS = ("force_https", "hsts", "geo_mode", "geo_policy_id", "bot_block_scanners", "bot_block_ai",
               "bot_block_tools", "bot_block_empty_ua", "probe_shield", "block_multipart", "rate_limit_rps",
               "rate_limit_burst", "security_headers")


def _find_upstream(s: Any, ref: str) -> Upstream:
    for u in s.execute(select(Upstream)).scalars():
        if str(u.id) == str(ref) or u.name == ref:
            return u
    raise ToolError(f"No upstream matches {ref}")


def _find_host(s: Any, ref: str) -> Optional[Host]:
    for h in s.execute(select(Host)).scalars():
        if str(h.id) == str(ref) or h.name == ref or ref in (h.domains or []):
            return h
    return None


@tool("Create upstream", read_only=False, name="Upstream name", address="Backend IP or hostname",
      port="Backend port", protocol="http or https", tls_verify="Verify the backend certificate",
      tls_sni="SNI to send to an https backend (default: the Host header)")
def create_upstream(name: str, address: str, port: int, protocol: Literal["http", "https"] = "http",
                    tls_verify: bool = False, tls_sni: Optional[str] = None) -> Dict[str, Any]:
    """Create a single-server upstream. Needs config_apply."""
    try:
        nm = v.name(name, "Upstream name")
        addr = v.upstream_address(address)
        prt = v.port(port)
        sni = v.hostname(tls_sni) if tls_sni else None
    except v.ValidationError as exc:
        raise ToolError(str(exc))
    with db.scope() as s:
        if s.execute(select(Upstream).where(Upstream.name == nm)).scalar_one_or_none():
            raise ToolError(f"Upstream {nm} already exists")
        up = Upstream(name=nm, protocol=protocol, tls_verify=bool(tls_verify), tls_sni=sni,
                      notes="Created by MCP", servers=[UpstreamServer(address=addr, port=prt)])
        s.add(up)
        s.flush()
        uid = up.id
        settings_mod.bump_generation(s)
    audit("upstream.create", nm, {"address": addr, "port": prt, "protocol": protocol})
    return {"id": uid, "name": nm, "server": f"{protocol}://{addr}:{prt}", "next": "config_preview then config_apply"}


@tool("Create proxy host", read_only=False, name="Host name", domain="Public hostname",
      upstream="Upstream id or name", upstream_host="Host header to send to the backend (default: the public one)",
      tunnel_only="Only accept requests that came through the Cloudflare tunnel",
      websocket="Allow websocket upgrades", allow_cidrs="Client CIDRs allowed (empty: everyone)",
      copy_security_from="Existing host whose security settings to copy (default: SALLYPORT_MCP_TEMPLATE_HOST)")
def create_proxy_host(name: str, domain: str, upstream: str, upstream_host: Optional[str] = None,
                      tunnel_only: bool = True, websocket: bool = True, allow_cidrs: Optional[List[str]] = None,
                      copy_security_from: Optional[str] = None) -> Dict[str, Any]:
    """Create a tunnel host (no TLS on Sallyport; Cloudflare terminates) with one "/" proxy location.
    Needs config_apply."""
    try:
        nm = v.name(name, "Host name")
        doms = v.domains(domain)
        uh = v.hostname(upstream_host) if upstream_host else None
        allow = v.cidrs(allow_cidrs or [])
    except v.ValidationError as exc:
        raise ToolError(str(exc))
    with db.scope() as s:
        for h in s.execute(select(Host)).scalars():
            clash = set(h.domains or []) & set(doms)
            if clash or h.name == nm:
                raise ToolError(f"{', '.join(sorted(clash)) or nm} already belongs to host '{h.name}'")
        up = _find_upstream(s, upstream)
        copy_security_from = copy_security_from or config.get("SALLYPORT_MCP_TEMPLATE_HOST")
        if not copy_security_from:
            raise ToolError("Pass copy_security_from or set SALLYPORT_MCP_TEMPLATE_HOST in /etc/sallyport/mcp.env")
        tpl = _find_host(s, copy_security_from)
        if tpl is None:
            raise ToolError(f"Template host {copy_security_from} not found")
        h = Host(name=nm, domains=doms, enabled=True, tls_mode="none", tunnel=True, tunnel_only=bool(tunnel_only),
                 allow_cidrs=allow, deny_cidrs=[], response_headers={}, maintenance={}, locations=[],
                 notes="Created by MCP")
        for f in COPY_FIELDS:
            setattr(h, f, copy.deepcopy(getattr(tpl, f)))
        s.add(h)
        s.flush()
        h.locations.append(Location(path="/", match_type="prefix", action="proxy", upstream_id=up.id,
                                    websocket=bool(websocket), preserve_host=True, upstream_host=uh))
        hid = h.id
        settings_mod.bump_generation(s)
    audit("host.create", nm, {"domains": doms, "upstream": up.name, "upstream_host": uh, "via": "mcp"})
    return {"id": hid, "name": nm, "domains": doms, "upstream": up.name, "upstream_host": uh,
            "tunnel_only": tunnel_only, "security_from": copy_security_from,
            "next": "config_preview then config_apply"}


def _tunnel_cfg(h: Dict[str, str], acct: str, hostname: str) -> tuple:
    r = requests.get(f"{_CF_API}/accounts/{acct}/cfd_tunnel", headers=h, timeout=TIMEOUT,
                     params={"is_deleted": "false", "per_page": 100}).json()
    if not r.get("success"):
        raise ToolError(f"Tunnel list failed: {r.get('errors')}")
    for t in r.get("result") or []:
        c = requests.get(f"{_CF_API}/accounts/{acct}/cfd_tunnel/{t['id']}/configurations", headers=h,
                         timeout=TIMEOUT).json()
        cfg = ((c.get("result") or {}).get("config")) or {}
        for i, rule in enumerate(cfg.get("ingress") or []):
            if rule.get("hostname") == hostname:
                return t, cfg, i
    raise ToolError(f"No tunnel ingress rule for {hostname}")


@tool("Repoint Cloudflare tunnel hostname", read_only=False, destructive=True, open_world=True,
      hostname="Public hostname of the ingress rule", service="New backend, e.g. http://<sallyport-ip>:80",
      http_host_header="Host header cloudflared sends (empty string clears it)",
      no_tls_verify="Skip backend TLS verification (omit to keep)")
def cloudflare_tunnel_route(hostname: str, service: str, http_host_header: Optional[str] = None,
                            no_tls_verify: Optional[bool] = None) -> Dict[str, Any]:
    """Change one ingress rule of a remotely managed tunnel and keep the rest. Returns the old rule so it
    can be put back with the same tool."""
    acct = config.get("CLOUDFLARE_ACCOUNT_ID")
    if not acct:
        raise ToolError("Set CLOUDFLARE_ACCOUNT_ID in /etc/sallyport/mcp.env")
    if not service.startswith(("http://", "https://", "tcp://", "ssh://", "http_status:")):
        raise ToolError("service must look like http://host:port or https://host:port")
    h = _cf_token()
    t, cfg, idx = _tunnel_cfg(h, acct, hostname)
    if not t.get("remote_config"):
        raise ToolError(f"Tunnel {t.get('name')} is locally managed; change its config.yml instead")
    new_cfg = copy.deepcopy(cfg)
    rule = new_cfg["ingress"][idx]
    before = copy.deepcopy(rule)
    rule["service"] = service
    o = rule.setdefault("originRequest", {})
    if http_host_header is not None:
        if http_host_header:
            o["httpHostHeader"] = http_host_header
        else:
            o.pop("httpHostHeader", None)
    if no_tls_verify is not None:
        o["noTLSVerify"] = bool(no_tls_verify)
    if not o:
        rule.pop("originRequest", None)
    r = requests.put(f"{_CF_API}/accounts/{acct}/cfd_tunnel/{t['id']}/configurations", headers=h,
                     json={"config": new_cfg}, timeout=TIMEOUT).json()
    if not r.get("success"):
        raise ToolError(f"Tunnel update failed (token needs Cloudflare Tunnel Edit): {r.get('errors')}")
    audit("cloudflare.tunnel_route", hostname, {"tunnel": t.get("name"), "before": before, "after": rule})
    return {"tunnel": t.get("name"), "hostname": hostname, "before": before, "after": rule,
            "version": (r.get("result") or {}).get("version")}
