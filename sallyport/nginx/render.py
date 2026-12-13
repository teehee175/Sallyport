"""Render the complete managed nginx configuration from database state.

Pure function of its input (no DB, no file writes), so the agent can render into a staging
directory and validate it with `nginx -t` before swapping it live.

Security boundary: the unprivileged web process can write the database, so every value is
re-validated here and every emitted string is quoted.
"""
from __future__ import annotations

import re

import datetime as dt
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import jinja2

from .. import __version__, bots, exploits, paths
from .. import validate as v
from ..settings import DEFAULTS, PRIVATE_CIDRS

TEMPLATES = Path(__file__).parent / "templates"
M = paths.MANAGED_NAME  # relative include root, e.g. "sallyport"


def q(value: Any) -> str:
    """Quote a string for nginx config (variables still interpolate)."""
    s = str(value)
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return '"' + s + '"'


def ql(value: Any) -> str:
    """Quote a string literally: '$' is not treated as a variable."""
    return q(value).replace("$", "${sp_dollar}")


def _env() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined,
        autoescape=False,
    )
    env.filters["q"] = q
    env.filters["ql"] = ql
    return env


@dataclass
class RenderInput:
    settings: Dict[str, Any]
    hosts: List[Any]
    streams: List[Any]
    upstreams: Dict[int, Any]
    certificates: Dict[int, Any]
    geo_policies: Dict[int, Any]
    bans: List[str]
    proxy_secret: str
    web_port: int = 8099
    generation: int = 0
    # Country code -> IPv4 ranges ("a-b") or IPv6 CIDRs; None when geo data is missing.
    geo_v4: Optional[Callable[[str], List[str]]] = None
    geo_v6: Optional[Callable[[str], List[str]]] = None
    legacy_http: bool = True
    legacy_stream: bool = True
    cert_ready: Callable[[Any], bool] = lambda cert: True
    now: Optional[dt.datetime] = None


@dataclass
class RenderResult:
    files: Dict[str, str]
    warnings: List[str] = field(default_factory=list)
    # Public listeners nginx must be allowed to bind (SELinux) / reach (firewall).
    bind_ports: Set[Tuple[int, str]] = field(default_factory=set)
    firewall_ports: Set[Tuple[int, str]] = field(default_factory=set)
    mux: bool = False
    passthrough_ports: Dict[int, int] = field(default_factory=dict)
    # Domains served on the Cloudflare Tunnel listener (for route instructions / API sync).
    tunnel_domains: List[str] = field(default_factory=list)
    # Remote connectors allowed to reach the tunnel listener (firewalld + nginx).
    tunnel_peers: List[str] = field(default_factory=list)


def certificate_files(cert: Any) -> Tuple[str, str]:
    if cert.kind in ("acme_dns", "acme_http"):
        live = paths.LE_CONFIG_DIR / "live" / f"sp-{cert.id}"
        return str(live / "fullchain.pem"), str(live / "privkey.pem")
    if cert.kind == "selfsigned":
        return str(paths.SSL_DIR / f"selfsigned-{cert.id}.crt"), str(paths.SSL_DIR / f"selfsigned-{cert.id}.key")
    return cert.cert_path or "", cert.key_path or ""


def normalize_bans(entries: List[str]) -> List[str]:
    """Validated, de-duplicated ban list in a stable order (IPv4 before IPv6, numeric).

    Shared with the agent's ban-only sync, so a fresh render never differs from the live files by ordering alone."""
    out = set()
    for b in entries:
        try:
            out.add(v.cidr(b))
        except v.ValidationError:
            continue
    return sorted(out, key=lambda c: (ipaddress.ip_network(c).version, ipaddress.ip_network(c)))


def cert_link_paths(cert_id: int) -> Tuple[str, str]:
    live = paths.SSL_DIR / "live"
    return str(live / f"cert-{cert_id}.crt"), str(live / f"cert-{cert_id}.key")


FALLBACK_CERT = (str(paths.SSL_DIR / "fallback.crt"), str(paths.SSL_DIR / "fallback.key"))
ADMIN_CERT = (str(paths.SSL_DIR / "admin.crt"), str(paths.SSL_DIR / "admin.key"))


class Renderer:
    def __init__(self, inp: RenderInput):
        self.inp = inp
        self.s = dict(DEFAULTS)
        self.s.update(inp.settings or {})
        self.res = RenderResult(files={})
        self.env = _env()
        self.mux = bool(self.s.get("mux.enabled"))
        self.shield = bool(self.s.get("security.exploit_shield", True))
        self.tunnel = self._tunnel_listener()
        self.ipv6 = bool(self.s.get("general.ipv6", True))
        self.http2 = " http2" if self.s.get("nginx.http2", True) else ""
        self.http_upstreams: Dict[int, dict] = {}
        self.stream_upstreams: Dict[int, dict] = {}
        self.geo_countries: Set[str] = set()
        self.http_geo_policies: Dict[int, dict] = {}
        self.stream_geo_policies: Dict[int, dict] = {}
        self.geo_available = inp.geo_v4 is not None and bool(self.s.get("geo.enabled", True))
        self.geo_v6 = self.geo_available and inp.geo_v6 is not None and bool(self.s.get("geo.ipv6", False))

    def warn(self, msg: str) -> None:
        self.res.warnings.append(msg)

    def _tunnel_listener(self) -> Optional[dict]:
        """Where nginx accepts cloudflared, and whose CF-Connecting-IP it believes.

        A remote connector needs a LAN listener anyone there could use to forge visitor IPs,
        so it stays closed until connector addresses are listed."""
        if self.s.get("tunnel.mode") not in ("token", "api"):
            return None
        port = paths.TUNNEL_PORT
        if self.s.get("tunnel.location") != "remote":
            return {"listen": f"127.0.0.1:{port}", "trusted": ["127.0.0.1"], "remote": False}
        ip = (self.s.get("general.server_ip") or self.s.get("admin.listen_ip") or "").strip()
        try:
            peers = v.connector_cidrs(self.s.get("tunnel.remote_cidrs") or [])
            addr = v.fmt_hostport(str(v.ip(ip)), port)
        except v.ValidationError as exc:
            self.warn(f"Cloudflare Tunnel: {exc}; listener left closed")
            return None
        if not peers:
            self.warn("Cloudflare Tunnel: no connector addresses listed; listener left closed")
            return None
        self.res.tunnel_peers = peers
        return {"listen": addr, "trusted": peers, "remote": True}

    def _exploit_rules(self) -> Dict[str, Any]:
        if not self.shield:
            return {"path": [], "raw": [], "headers": [], "source": exploits.HEADER_SOURCE}
        try:
            extra = exploits.clean_extra(self.s.get("security.exploit_extra"))
        except v.ValidationError as exc:
            self.warn(f"Exploit shield: {exc}; custom patterns skipped")
            extra = []
        feed = []
        for e in self.s.get("security.exploit_feed") or []:
            try:
                rid = str(e["id"])
                if not re.fullmatch(r"feed-[A-Za-z0-9-]{1,40}", rid):
                    raise ValueError(rid)
                exploits.clean_extra([e["rx"]])
                feed.append((e["rx"], rid))
            except (KeyError, TypeError, ValueError, v.ValidationError) as exc:
                self.warn(f"Exploit feed: entry skipped ({exc})")
        entries = exploits.nginx_entries(self.s.get("security.exploit_disabled") or [], extra, feed)
        return {**entries, "source": exploits.HEADER_SOURCE}

    @staticmethod
    def _int(value: Any, lo: int, hi: int, default: int) -> int:
        """Clamp a numeric value from the DB; never raises."""
        try:
            n = int(value)
        except (TypeError, ValueError):
            return default
        return max(lo, min(hi, n))

    def https_listens(self, default: bool = False) -> List[str]:
        suffix = " default_server" if default else ""
        if self.mux:
            return [f"127.0.0.1:{paths.MUX_HTTPS_PORT} ssl{self.http2} proxy_protocol{suffix}"]
        out = [f"443 ssl{self.http2}{suffix}"]
        if self.ipv6:
            out.append(f"[::]:443 ssl{self.http2}{suffix}")
        return out

    def http_listens(self, default: bool = False) -> List[str]:
        suffix = " default_server" if default else ""
        out = [f"80{suffix}"]
        if self.ipv6:
            out.append(f"[::]:80{suffix}")
        return out

    def cert_for(self, cert_id: Optional[int], label: str) -> Tuple[str, str, bool]:
        """Certificates go through stable symlinks the agent points at the issued files or the fallback,
        so activating or renewing one needs a reload, not a re-render."""
        cert = self.inp.certificates.get(cert_id) if cert_id else None
        if cert is None:
            self.warn(f"{label}: no certificate selected; serving the self-signed fallback")
            return FALLBACK_CERT[0], FALLBACK_CERT[1], True
        crt, key = cert_link_paths(cert.id)
        ready = self.inp.cert_ready(cert)
        if not ready:
            self.warn(f"{label}: certificate '{cert.name}' is not issued yet; serving the self-signed fallback")
        return crt, key, not ready

    def _servers(self, up: Any) -> List[dict]:
        out = []
        for srv in up.servers:
            try:
                addr = v.upstream_address(srv.address)
                port = v.port(srv.port)
            except v.ValidationError as exc:
                self.warn(f"Upstream '{up.name}': skipping server {srv.address}: {exc}")
                continue
            params = []
            if srv.weight and srv.weight != 1:
                params.append(f"weight={int(srv.weight)}")
            params.append(f"max_fails={int(srv.max_fails or 0)}")
            params.append(f"fail_timeout={int(srv.fail_timeout or 10)}s")
            if srv.backup and up.lb_method not in ("ip_hash", "random"):
                params.append("backup")
            if srv.down:
                params.append("down")
            out.append({"addr": v.fmt_hostport(addr, port), "params": " ".join(params)})
        return out

    def http_upstream(self, up_id: Optional[int]) -> Optional[dict]:
        if up_id is None:
            return None
        if up_id in self.http_upstreams:
            return self.http_upstreams[up_id]
        up = self.inp.upstreams.get(up_id)
        if up is None:
            return None
        servers = self._servers(up)
        if not servers:
            self.warn(f"Upstream '{up.name}' has no usable servers")
            return None
        method = {"least_conn": "least_conn", "ip_hash": "ip_hash", "random": "random two least_conn"}.get(
            up.lb_method or "", ""
        )
        try:
            tls_sni = v.hostname(up.tls_sni) if up.tls_sni else "$host"
        except v.ValidationError as exc:
            self.warn(f"Upstream '{up.name}': {exc}; using $host for SNI")
            tls_sni = "$host"
        first = servers[0]["addr"]
        default_host = first
        for suffix in (":80", ":443"):
            if first.endswith(suffix):
                default_host = first[: -len(suffix)]
        view = {
            "id": up.id,
            "name": f"sp_up_{up.id}",
            "label": up.name,
            "method": method,
            "servers": servers,
            # Idle connections are pooled per IP, so TLS ones would carry other paths' SNI.
            "keepalive": 0 if up.protocol == "https" else max(0, min(int(up.keepalive or 0), 512)),
            "scheme": "https" if up.protocol == "https" else "http",
            "tls_verify": bool(up.tls_verify),
            "tls_sni": tls_sni,
            "default_host": default_host,
        }
        self.http_upstreams[up_id] = view
        return view

    def stream_upstream(self, up_id: Optional[int]) -> Optional[dict]:
        if up_id is None:
            return None
        if up_id in self.stream_upstreams:
            return self.stream_upstreams[up_id]
        up = self.inp.upstreams.get(up_id)
        if up is None:
            return None
        servers = self._servers(up)
        if not servers:
            self.warn(f"Upstream '{up.name}' has no usable servers")
            return None
        method = {
            "least_conn": "least_conn",
            "ip_hash": "hash $remote_addr consistent",
            "random": "random two least_conn",
        }.get(up.lb_method or "", "")
        view = {"id": up.id, "name": f"sp_sup_{up.id}", "label": up.name, "method": method, "servers": servers}
        self.stream_upstreams[up_id] = view
        return view

    def geo_policy(self, pid: Optional[int], ctx: str) -> Optional[dict]:
        if pid is None or not self.geo_available:
            return None
        pol = self.inp.geo_policies.get(pid)
        if pol is None:
            return None
        try:
            countries = v.country_codes(pol.countries or [])
        except v.ValidationError as exc:
            self.warn(f"Geo policy '{pol.name}': {exc}")
            return None
        if not countries:
            return None
        self.geo_countries.update(countries)
        view = {
            "id": pol.id,
            "name": pol.name,
            "var": f"sp_geo_p{pol.id}" if ctx == "http" else f"sp_sgeo_p{pol.id}",
            "mode": pol.mode,
            "countries": countries,
            "action": 444 if pol.action == 444 else 403,
        }
        (self.http_geo_policies if ctx == "http" else self.stream_geo_policies)[pol.id] = view
        return view

    def effective_geo(self, mode: str, pid: Optional[int], ctx: str) -> Optional[dict]:
        if mode == "off":
            return None
        if mode == "policy":
            return self.geo_policy(pid, ctx)
        return self.geo_policy(self.s.get("geo.default_policy_id"), ctx)

    def _security_headers(self, h: Any, tls: bool) -> Dict[str, str]:
        out: Dict[str, str] = {}
        if h.security_headers:
            out["X-Content-Type-Options"] = "nosniff"
            out["Referrer-Policy"] = "strict-origin-when-cross-origin"
            out["X-Frame-Options"] = "SAMEORIGIN"
        if tls and h.hsts:
            out["Strict-Transport-Security"] = "max-age=63072000"
        return out

    def _clean_headers(self, raw: Any, label: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, val in (raw or {}).items():
            try:
                k2 = v.header_name(k)
                out[k2] = v.no_ctrl(str(val), f"{label} header {k2}")
            except v.ValidationError as exc:
                self.warn(f"{label}: {exc}")
        return out

    def _cidrs(self, raw: Any, label: str) -> List[str]:
        try:
            return v.cidrs(raw or [])
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}")
            return []

    def _maintenance(self, h: Any, tls: bool) -> Optional[dict]:
        m = h.maintenance or {}
        if not m.get("enabled"):
            return None
        label = f"Host '{h.name}' maintenance"
        try:
            unlock = v.location_path(m.get("unlock_path") or "/__unlock", "exact")
            key = v.url_safe_secret(m.get("key", ""))
            cname = v.cookie_name(m.get("cookie_name") or "sp_unlock")
            cval = v.cookie_value(m.get("cookie_value") or "")
            cdom = v.cookie_domain(m.get("cookie_domain"))
            max_age = self._int(m.get("cookie_max_age", 604800), 60, 31536000, 604800)
            status = 200 if self._int(m.get("status"), 100, 599, 503) == 200 else 503
            # Newlines are kept (q() escapes them) so inline <script> comments stay intact.
            html = v.text_block(m.get("html") or "", "Maintenance page", 200_000)
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}; gate disabled")
            return None
        cookie = f"{cname}={cval}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"
        if tls:
            cookie += "; Secure"
        if cdom:
            cookie += f"; Domain={cdom}"
        return {
            "unlock_path": unlock,
            "key": key,
            "cookie_name": cname,
            "cookie_value": cval,
            "set_cookie": cookie,
            "status": status,
            "html": html or "<!doctype html><title>Maintenance</title><h1>Down for maintenance</h1>",
        }

    def _location(self, h: Any, loc: Any, base_headers: Dict[str, str]) -> Optional[dict]:
        label = f"Host '{h.name}' location {loc.path}"
        try:
            mt = loc.match_type if loc.match_type in ("prefix", "exact", "regex", "iregex") else "prefix"
            path = v.location_path(loc.path, mt)
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}; skipped")
            return None
        modifier = {"prefix": "", "exact": "= ", "regex": "~ ", "iregex": "~* "}[mt]
        token = q(path) if mt in ("regex", "iregex") else path
        headers = dict(base_headers)
        headers.update(self._clean_headers(loc.response_headers, label))
        headers = {k: val for k, val in headers.items() if val != "-"}
        view: Dict[str, Any] = {
            "id": loc.id,
            "modifier": modifier,
            "token": token,
            "path": path,
            "action": loc.action,
            "allow_cidrs": self._cidrs(loc.allow_cidrs, label),
            "maintenance_bypass": bool(loc.maintenance_bypass),
            "add_headers": sorted(headers.items()),
            "client_max_body_size": None,
        }
        try:
            view["client_max_body_size"] = v.size(loc.client_max_body_size)
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}")
        if loc.action == "redirect":
            try:
                view["redirect_url"] = v.redirect_url(loc.redirect_url or "")
            except v.ValidationError as exc:
                self.warn(f"{label}: {exc}; skipped")
                return None
            view["redirect_code"] = loc.redirect_code if loc.redirect_code in (301, 302, 307, 308) else 302
            return view
        if loc.action == "return":
            view["return_code"] = self._int(loc.return_code, 200, 599, 404)
            try:
                view["return_body"] = v.text_block(loc.return_body or "", "Response body", 10_000)
            except v.ValidationError as exc:
                self.warn(f"{label}: {exc}")
                view["return_body"] = ""
            return view
        up = self.http_upstream(loc.upstream_id)
        if up is None:
            self.warn(f"{label}: upstream missing or empty; responding 502")
            view["action"] = "return"
            view["return_code"] = 502
            view["return_body"] = ""
            return view
        uri = ""
        if loc.path_mode == "strip" and mt in ("prefix", "exact"):
            uri = "/"
        elif loc.path_mode == "replace" and mt in ("prefix", "exact"):
            try:
                uri = v.upstream_path(loc.upstream_path) or "/"
            except v.ValidationError as exc:
                self.warn(f"{label}: {exc}")
        send_host = None
        if loc.upstream_host:
            try:
                send_host = v.hostname(loc.upstream_host)
            except v.ValidationError as exc:
                self.warn(f"{label}: {exc}; ignored")
        view.update(
            {
                "proxy_pass": f"{up['scheme']}://{up['name']}{uri}",
                "host_header": send_host or ("$host" if loc.preserve_host else up["default_host"]),
                "send_host": send_host,
                "send_host_re": send_host.replace(".", r"\.") if send_host else None,
                "websocket": bool(loc.websocket),
                "connect_timeout": self._int(loc.connect_timeout, 1, 300, 10),
                "read_timeout": self._int(loc.read_timeout, 1, 86400, 60),
                "send_timeout": self._int(loc.send_timeout, 1, 86400, 60),
                "buffering": bool(loc.buffering),
                "request_headers": sorted(self._clean_headers(loc.request_headers, label).items()),
                "tls": up["scheme"] == "https",
                "tls_verify": up["tls_verify"],
                # An SNI set on the upstream still wins; otherwise TLS names what Host names.
                "tls_sni": send_host if send_host and up["tls_sni"] == "$host" else up["tls_sni"],
            }
        )
        return view

    def render_host(self, h: Any, seen_domains: Dict[str, str]) -> Optional[str]:
        label = f"Host '{h.name}'"
        try:
            domains = v.domains(h.domains or [])
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}; host skipped")
            return None
        fresh = []
        for d in domains:
            if d in seen_domains:
                self.warn(f"{label}: domain {d} already used by '{seen_domains[d]}'; ignored here")
            else:
                seen_domains[d] = h.name
                fresh.append(d)
        if not fresh:
            self.warn(f"{label}: no domains; host skipped")
            return None
        mode = h.tls_mode if h.tls_mode in ("terminate", "passthrough", "none") else "terminate"
        tls = mode == "terminate"
        wants_tunnel = bool(getattr(h, "tunnel", False))
        view: Dict[str, Any] = {
            "id": h.id,
            "name": h.name,
            "domains": fresh,
            "mode": mode,
            "force_https": bool(h.force_https) and mode != "none",
            "tunnel": wants_tunnel and self.tunnel and mode != "passthrough",
        }
        view["tunnel_only"] = bool(view["tunnel"] and h.tunnel_only)
        if wants_tunnel and not self.tunnel:
            self.warn(f"{label}: marked for Cloudflare Tunnel, but the tunnel is off (Tunnel page)")
        if wants_tunnel and mode == "passthrough":
            self.warn(f"{label}: passthrough hosts can't be served through the Cloudflare Tunnel listener")
        if view["tunnel"]:
            self.res.tunnel_domains += fresh
        if mode == "passthrough":
            if not self.mux:
                self.warn(f"{label}: TLS passthrough needs the SNI multiplexer (Settings → TLS passthrough); host skipped")
                return None
            up = self.stream_upstream(h.passthrough_upstream_id)
            if up is None:
                self.warn(f"{label}: passthrough upstream missing; host skipped")
                return None
            idx = len(self.res.passthrough_ports)
            port = paths.PASSTHROUGH_PORT_BASE + idx
            if port > paths.PASSTHROUGH_PORT_MAX:
                self.warn(f"{label}: too many passthrough hosts; skipped")
                return None
            self.res.passthrough_ports[h.id] = port
            self._passthrough.append(
                {
                    "id": h.id,
                    "name": h.name,
                    "domains": fresh,
                    "port": port,
                    "upstream": up["name"],
                    "proxy_protocol": bool(h.passthrough_proxy_protocol),
                }
            )
        else:
            if tls:
                crt, key, fallback = self.cert_for(h.certificate_id, label)
                view.update({"cert": crt, "key": key, "fallback_cert": fallback})
            base_headers = self._security_headers(h, tls)
            base_headers.update(self._clean_headers(h.response_headers, label))
            locations = []
            for loc in h.locations:
                if not loc.enabled:
                    continue
                lv = self._location(h, loc, base_headers)
                if lv:
                    locations.append(lv)
            if not locations:
                self.warn(f"{label}: no enabled locations; returns 404")
            geo = self.effective_geo(h.geo_mode or "inherit", h.geo_policy_id, "http")
            try:
                body_size = v.size(h.client_max_body_size) or v.size(self.s.get("nginx.client_max_body_size"))
            except v.ValidationError:
                body_size = "100m"
            rate = None
            if h.rate_limit_rps:
                rate = {
                    "rps": self._int(h.rate_limit_rps, 1, 100000, 10),
                    "burst": self._int(h.rate_limit_burst, 0, 100000, 50),
                }
            view.update(
                {
                    "base_headers": sorted((k, val) for k, val in base_headers.items() if val != "-"),
                    "locations": locations,
                    "geo": geo,
                    "block_status": 444 if self._int(self.s.get("security.block_status"), 100, 599, 403) == 444 else 403,
                    "bots": {
                        "scanner": bool(h.bot_block_scanners),
                        "ai": bool(h.bot_block_ai),
                        "tool": bool(h.bot_block_tools),
                        "empty": bool(h.bot_block_empty_ua),
                    },
                    "probe_shield": bool(h.probe_shield),
                    "block_multipart": bool(h.block_multipart),
                    "restricted": any(loc["allow_cidrs"] for loc in locations),
                    # A connector inside an allowed subnet must not pass as an allowed client.
                    "connectors": self.tunnel["trusted"] if view["tunnel"] else [],
                    "allow_cidrs": self._cidrs(h.allow_cidrs, label),
                    "deny_cidrs": self._cidrs(h.deny_cidrs, label),
                    "rate": rate,
                    "body_size": body_size,
                    "maintenance": self._maintenance(h, tls),
                }
            )
        return self.env.get_template("host.conf.j2").render(
            h=view,
            shield=self.shield,
            mux=self.mux,
            tunnel=self.tunnel,
            https_listens=self.https_listens(),
            http_listens=self.http_listens(),
            acme_webroot=str(paths.ACME_WEBROOT),
            ca_bundle=paths.SYSTEM_CA_BUNDLE,
        )

    def render_stream(self, st: Any, used: Set[Tuple[int, str]]) -> Optional[str]:
        label = f"Stream '{st.name}'"
        try:
            port = v.port(st.listen_port)
            addr = str(v.ip(st.listen_address)) if st.listen_address else ""
        except v.ValidationError as exc:
            self.warn(f"{label}: {exc}; skipped")
            return None
        lo, hi = paths.INTERNAL_PORT_RANGE
        reserved = {80, 443, self._int(self.s.get("admin.port"), 1, 65535, 8443)}
        if port in reserved or lo <= port <= hi:
            self.warn(f"{label}: port {port} is reserved; skipped")
            return None
        protos = ["tcp", "udp"] if st.protocol == "both" else [("udp" if st.protocol == "udp" else "tcp")]
        for p in protos:
            if (port, p) in used:
                self.warn(f"{label}: {p}/{port} already used by another stream; skipped")
                return None
        up = self.stream_upstream(st.upstream_id)
        if up is None:
            self.warn(f"{label}: upstream missing; skipped")
            return None
        geo = self.geo_policy(st.geo_policy_id, "stream") if st.geo_policy_id else None
        listens = []
        for p in protos:
            used.add((port, p))
            self.res.bind_ports.add((port, p))
            if st.open_firewall:
                self.res.firewall_ports.add((port, p))
            udp = " udp" if p == "udp" else ""
            if addr:
                listens.append({"proto": p, "spec": f"{v.fmt_hostport(addr, port)}{udp}"})
            else:
                listens.append({"proto": p, "spec": f"{port}{udp}"})
                if self.ipv6:
                    listens.append({"proto": p, "spec": f"[::]:{port}{udp}"})
        view = {
            "id": st.id,
            "name": st.name,
            "listens": listens,
            "upstream": up["name"],
            "geo": geo,
            "allow_cidrs": self._cidrs(st.allow_cidrs, label),
            "proxy_timeout": self._int(st.proxy_timeout, 1, 604800, 600),
            "connect_timeout": self._int(st.connect_timeout, 1, 300, 10),
            "proxy_protocol": bool(st.proxy_protocol),
        }
        return self.env.get_template("stream.conf.j2").render(st=view, blackhole=paths.BLACKHOLE_PORT, managed=M)

    def render(self) -> RenderResult:
        inp, s, files = self.inp, self.s, self.res.files
        self._passthrough: List[dict] = []
        self.res.mux = self.mux
        now = inp.now or dt.datetime.now(dt.timezone.utc)
        header = {
            "version": __version__,
            "generation": inp.generation,
            "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

        # Hosts first: they register upstreams, geo policies and passthrough routes.
        seen: Dict[str, str] = {}
        admin_fqdn = (s.get("admin.fqdn") or "").strip()
        if admin_fqdn:
            try:
                admin_fqdn = v.domain(admin_fqdn, allow_wildcard=False)
                seen[admin_fqdn] = "admin panel"
            except v.ValidationError as exc:
                self.warn(f"Admin FQDN: {exc}")
                admin_fqdn = ""
        for h in sorted(inp.hosts, key=lambda x: x.id):
            if not h.enabled:
                continue
            out = self.render_host(h, seen)
            if out:
                files[f"{M}/http/50-host-{h.id}.conf"] = out

        stream_files: Dict[str, str] = {}
        used: Set[Tuple[int, str]] = set()
        for st in sorted(inp.streams, key=lambda x: x.id):
            if not st.enabled:
                continue
            out = self.render_stream(st, used)
            if out:
                stream_files[f"{M}/stream/50-stream-{st.id}.conf"] = out

        # Bans feed both the http geo map and the stream deny list.
        bans = normalize_bans(inp.bans)
        if len(bans) < len(set(inp.bans)):
            self.warn("Ignored invalid entries in the ban list")

        # Geo tables hold only countries an active policy references. IPv4 uses nginx
        # "ranges" mode; IPv6 CIDRs are optional because they are far more numerous.
        v4_lines: List[str] = []
        v6_lines: List[str] = []
        for cc in sorted(self.geo_countries) if self.geo_available else []:
            v4_lines += [f"{r} {cc};" for r in inp.geo_v4(cc)]  # type: ignore[misc]
            if self.geo_v6:
                v6_lines += [f"{n} {cc};" for n in inp.geo_v6(cc)]  # type: ignore[misc]
        for net in PRIVATE_CIDRS:
            n = ipaddress.ip_network(net)
            if n.version == 4:
                v4_lines.append(f"{n.network_address}-{n.broadcast_address} LAN;")
            else:
                v6_lines.append(f"{n} LAN;")
        files[f"{M}/geo/cc4.map"] = "\n".join(v4_lines) + "\n"
        files[f"{M}/geo/cc6.map"] = "\n".join(v6_lines) + "\n"

        try:
            admin_cidrs = v.cidrs(s.get("admin.allowed_cidrs") or [])
        except v.ValidationError as exc:
            self.warn(f"Admin allowlist: {exc}")
            admin_cidrs = []
        if not admin_cidrs:
            self.warn("Admin allowlist is empty: the admin panel is unreachable until you add a subnet")
        admin_ip = (s.get("admin.listen_ip") or "").strip()
        admin_port = self._int(s.get("admin.port"), 1, 65535, 8443)
        try:
            admin_listen = v.fmt_hostport(str(v.ip(admin_ip)), admin_port) if admin_ip else str(admin_port)
        except v.ValidationError:
            self.warn(f"Admin listen IP {admin_ip!r} invalid; listening on all addresses")
            admin_listen = str(admin_port)
        self.res.bind_ports.add((admin_port, "tcp"))
        admin_fqdn_cert = None
        if admin_fqdn:
            crt, key, _ = self.cert_for(s.get("admin.fqdn_cert_id"), "Admin FQDN")
            admin_fqdn_cert = {"cert": crt, "key": key}

        if self.mux:
            self.res.bind_ports.add((443, "tcp"))
        self.res.bind_ports.add((80, "tcp"))
        if not self.mux:
            self.res.bind_ports.add((443, "tcp"))

        ua_entries = [(f"~*{rx}", cls) for rx, cls in bots.nginx_ua_map_entries()]
        ctx = {
            **header,
            "s": s,
            "mux": self.mux,
            "ipv6": self.ipv6,
            "http_log": str(paths.HTTP_LOG),
            "stream_log": str(paths.STREAM_LOG),
            "ua_entries": ua_entries,
            "probe_regex": "~*" + bots.nginx_probe_regex(),
            "exploit": self._exploit_rules(),
            "geo_v6": self.geo_v6,
            "geo_http": sorted(self.http_geo_policies.values(), key=lambda p: p["id"]),
            "geo_stream": sorted(self.stream_geo_policies.values(), key=lambda p: p["id"]),
            "bans": bans,
            "http_upstreams": sorted(self.http_upstreams.values(), key=lambda u: u["id"]),
            "stream_upstreams": sorted(self.stream_upstreams.values(), key=lambda u: u["id"]),
            "passthrough": self._passthrough,
            "https_listens": self.https_listens(),
            "https_listens_default": self.https_listens(default=True),
            "http_listens": self.http_listens(),
            "http_listens_default": self.http_listens(default=True),
            "acme_webroot": str(paths.ACME_WEBROOT),
            "catchall_http": str(s.get("catchall.http") or "444"),
            "catchall_redirect": s.get("catchall.redirect_url") or "",
            "catchall_https": s.get("catchall.https") or "reject",
            "fallback_cert": FALLBACK_CERT,
            "admin_cert": ADMIN_CERT,
            "admin_listen": admin_listen,
            "admin_cidrs": admin_cidrs,
            "admin_fqdn": admin_fqdn,
            "admin_fqdn_cert": admin_fqdn_cert,
            "web_port": int(inp.web_port),
            "proxy_secret": inp.proxy_secret,
            "mux_https_port": paths.MUX_HTTPS_PORT,
            "tunnel": self.tunnel,
            "tunnel_port": paths.TUNNEL_PORT,
            # With the multiplexer, 127.0.0.1 is the mux and not a local connector.
            "tunnel_peers": self.tunnel["trusted"] if self.tunnel and not self.mux else self.res.tunnel_peers,
            "blackhole_port": paths.BLACKHOLE_PORT,
            "legacy_http": inp.legacy_http and bool(s.get("nginx.include_legacy", True)),
            "legacy_stream": inp.legacy_stream and bool(s.get("nginx.include_legacy", True)),
            "legacy_http_glob": paths.LEGACY_HTTP_GLOB,
            "legacy_stream_glob": paths.LEGACY_STREAM_GLOB,
            "modules_glob": paths.NGINX_MODULES_GLOB,
            "nginx_user": paths.NGINX_USER,
            "error_log": str(paths.NGINX_ERROR_LOG),
            "pid_file": paths.NGINX_PID,
            "managed": M,
            "worker_connections": self._int(s.get("nginx.worker_connections"), 512, 65535, 4096),
            "rlimit_nofile": self._int(s.get("nginx.rlimit_nofile"), 1024, 1048576, 16384),
            "legacy_access_log": bool(s.get("nginx.legacy_access_log", True)),
        }
        if self.mux and ctx["legacy_http"]:
            self.warn("SNI multiplexer is enabled: legacy conf.d files must not listen on :443")
        if self.res.passthrough_ports or self.mux:
            self.res.bind_ports.add((paths.MUX_HTTPS_PORT, "tcp"))
        if self.tunnel:
            self.res.bind_ports.add((paths.TUNNEL_PORT, "tcp"))
        env = self.env
        files["nginx.conf"] = env.get_template("nginx.conf.j2").render(**ctx)
        files[f"{M}/http/00-base.conf"] = env.get_template("http_base.conf.j2").render(**ctx)
        files[f"{M}/http/10-geo.conf"] = env.get_template("http_geo.conf.j2").render(**ctx)
        files[f"{M}/http/20-bans.conf"] = env.get_template("http_bans.conf.j2").render(**ctx)
        files[f"{M}/http/30-catchall.conf"] = env.get_template("http_catchall.conf.j2").render(**ctx)
        files[f"{M}/http/40-admin.conf"] = env.get_template("http_admin.conf.j2").render(**ctx)
        files[f"{M}/http/45-upstreams.conf"] = env.get_template("http_upstreams.conf.j2").render(**ctx)
        files[f"{M}/snippets/admin-proxy.inc"] = env.get_template("admin_proxy.inc.j2").render(**ctx)
        files[f"{M}/snippets/stream-bans.inc"] = env.get_template("stream_bans.inc.j2").render(**ctx)
        files[f"{M}/stream/00-base.conf"] = env.get_template("stream_base.conf.j2").render(**ctx)
        if self.mux:
            files[f"{M}/stream/10-mux.conf"] = env.get_template("stream_mux.conf.j2").render(**ctx)
        files.update(stream_files)
        return self.res


def render(inp: RenderInput) -> RenderResult:
    return Renderer(inp).render()
