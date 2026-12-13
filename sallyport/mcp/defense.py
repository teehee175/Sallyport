"""Bans, exploit shield, settings, hosts and config apply, all through Sallyport's own DB and agent."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from typing import Any, Dict, List, Literal, Optional

from sqlalchemy import or_, select

from .. import db, exploits
from .. import settings as settings_mod
from .. import validate as v
from ..agent import client as agent
from ..db.models import Ban, ConfigRevision, GeoPolicy, Host, Location, utcnow
from ..web import queries
from . import config
from . import edge as edge_mod
from .common import audit, limit, rows, since_ts
from .protocol import ToolError, tool

CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)
MIN_PREFIX = {4: 8, 6: 32}
# Settings the collector or panel read live; everything else changes rendered nginx config.
LIVE_PREFIXES = ("autoban.", "logs.", "security.session_hours", "security.idle_minutes", "security.login_",
                 "security.lockout_minutes", "security.require_mfa")
HOST_FIELDS = {
    "enabled": bool, "force_https": bool, "hsts": bool, "probe_shield": bool, "bot_block_scanners": bool,
    "bot_block_ai": bool, "bot_block_tools": bool, "bot_block_empty_ua": bool, "block_multipart": bool,
    "security_headers": bool, "tunnel_only": bool, "rate_limit_rps": (int, type(None)), "rate_limit_burst": int,
    "allow_cidrs": list, "deny_cidrs": list, "client_max_body_size": (str, type(None)),
    "geo_mode": str, "geo_policy_id": (int, type(None)),
}


def _settings() -> Dict[str, Any]:
    with db.scope() as s:
        return settings_mod.get_all(s)


def _agent(cmd: str, args: Optional[dict] = None, timeout: float = 180) -> Any:
    try:
        return agent.call(cmd, args, user=config.AUDIT_USER, timeout=timeout)
    except agent.AgentError as exc:
        raise ToolError(f"Sallyport agent: {exc}") from None


def _overlaps(net: Any, cidrs: Any) -> Optional[str]:
    for c in cidrs or []:
        try:
            other = ipaddress.ip_network(c, strict=False)
        except (ValueError, TypeError):
            continue
        if other.version == net.version and net.overlaps(other):
            return str(c)
    return None


def check_ban_target(cidr: str, force: bool) -> str:
    """Normalise and refuse targets that would cut off the admin, private ranges, Cloudflare or this server."""
    try:
        c = v.cidr(cidr)
    except v.ValidationError as exc:
        raise ToolError(str(exc)) from None
    net = ipaddress.ip_network(c, strict=False)
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ToolError(f"{c} is too broad (minimum /{MIN_PREFIX[net.version]})")
    st = _settings()
    hit = _overlaps(net, st.get("admin.allowed_cidrs"))
    if hit:
        raise ToolError(f"{c} overlaps the admin allowlist ({hit}); refusing even with force")
    server_ip = st.get("general.server_ip")
    if server_ip and _overlaps(net, [server_ip]):
        raise ToolError(f"{c} contains this server's own address")
    if not force:
        hit = _overlaps(net, st.get("autoban.exempt_cidrs"))
        if hit:
            raise ToolError(f"{c} overlaps an auto-ban exempt range ({hit}); pass force=true if intended")
        hit = _overlaps(net, CLOUDFLARE_RANGES)
        if hit:
            raise ToolError(f"{c} overlaps Cloudflare ({hit}); banning it can drop all proxied visitors. "
                            f"Pass force=true if intended")
        hit = _overlaps(net, st.get("tunnel.remote_cidrs"))
        if hit:
            raise ToolError(f"{c} overlaps a Cloudflare Tunnel connector ({hit}); pass force=true if intended")
    return c


def _sync() -> Dict[str, Any]:
    try:
        return agent.call("bans.sync", None, user=config.AUDIT_USER, timeout=90)
    except agent.AgentError as exc:
        return {"ok": False, "output": f"saved, but the agent did not load it: {exc}"}


def _upsert_ban(s: Any, cidr: str, minutes: int, reason: str) -> None:
    ban = s.execute(select(Ban).where(Ban.cidr == cidr)).scalar_one_or_none()
    if ban is None:
        ban = Ban(cidr=cidr, hits=0)
        s.add(ban)
    ban.reason, ban.source, ban.created_by = reason[:255], "manual", config.AUDIT_USER
    ban.created_at = utcnow()
    ban.expires_at = utcnow() + dt.timedelta(minutes=minutes) if minutes else None


@tool("Ban IP or subnet", read_only=False, destructive=True, idempotent=True,
      cidr="IP or CIDR to ban", minutes="Ban length in minutes; 0 = permanent", reason="Shown in the panel and audit log",
      force="Allow private/exempt ranges and Cloudflare ranges (never the admin allowlist)",
      edge="Also block upstream: any of fortigate, cloudflare")
def ban(cidr: str, minutes: int = 1440, reason: str = "manual (mcp)", force: bool = False,
        edge: Optional[List[str]] = None) -> Dict[str, Any]:
    """Add a manual Sallyport ban (global nginx deny on every host and stream) and load it immediately via the
    agent's bans.sync. Re-banning updates the reason and expiry. Refuses the admin allowlist, this server,
    and (without force) private/exempt ranges and Cloudflare ranges."""
    c = check_ban_target(cidr, force)
    reason = v.no_ctrl(reason, "Reason", 255) or "manual (mcp)"
    with db.scope() as s:
        _upsert_ban(s, c, max(0, int(minutes)), reason)
    audit("ban.add", c, {"minutes": minutes, "reason": reason, "force": force})
    out: Dict[str, Any] = {"cidr": c, "minutes": minutes, "sync": _sync()}
    if edge:
        out["edge"] = _edge_block(c, reason, edge)
    return out


def _edge_block(c: str, reason: str, targets: List[str]) -> Dict[str, Any]:
    res: Dict[str, Any] = {}
    for t in targets:
        try:
            res[t] = edge_mod.block(t, c, reason)
        except Exception as exc:
            res[t] = {"ok": False, "error": str(exc)}
    return res


@tool("Ban many", read_only=False, destructive=True, idempotent=True,
      cidrs="IPs/CIDRs (list or comma separated)", minutes="Ban length; 0 = permanent", reason="Reason",
      force="Allow exempt and Cloudflare ranges")
def ban_many(cidrs: List[str], minutes: int = 1440, reason: str = "bulk (mcp)", force: bool = False) -> Dict[str, Any]:
    """Ban a list of addresses in one transaction and a single nginx reload. Invalid or refused entries are
    reported and skipped."""
    ok, refused = [], {}
    for raw in cidrs[:2000]:
        try:
            ok.append(check_ban_target(raw, force))
        except ToolError as exc:
            refused[raw] = str(exc)
    reason = v.no_ctrl(reason, "Reason", 255) or "bulk (mcp)"
    if ok:
        with db.scope() as s:
            for c in dict.fromkeys(ok):
                _upsert_ban(s, c, max(0, int(minutes)), reason)
        audit("ban.add", f"{len(ok)} entries", {"cidrs": ok[:200], "minutes": minutes, "reason": reason})
    return {"banned": ok, "refused": refused, "sync": _sync() if ok else None}


@tool("Unban", read_only=False, destructive=True, idempotent=True, cidr="Exact IP or CIDR as listed",
      edge="Also remove from: fortigate, cloudflare")
def unban(cidr: str, edge: Optional[List[str]] = None) -> Dict[str, Any]:
    """Remove a ban (manual or automatic) and reload the ban list. Note that removing an auto-ban also forgets
    its repeat-offender history."""
    try:
        c = v.cidr(cidr)
    except v.ValidationError as exc:
        raise ToolError(str(exc)) from None
    with db.scope() as s:
        b = s.execute(select(Ban).where(Ban.cidr == c)).scalar_one_or_none()
        if b is None:
            raise ToolError(f"No ban for {c}")
        detail = {"reason": b.reason, "source": b.source}
        s.delete(b)
    audit("ban.remove", c, detail)
    out: Dict[str, Any] = {"cidr": c, "removed": detail, "sync": _sync()}
    if edge:
        out["edge"] = {}
        for t in edge:
            try:
                out["edge"][t] = edge_mod.unblock(t, c)
            except Exception as exc:
                out["edge"][t] = {"ok": False, "error": str(exc)}
    return out


@tool("List bans", scope="active, expired or all", source="manual or auto", contains="Substring of CIDR or reason",
      limit_rows="Rows")
def list_bans(scope: Literal["active", "expired", "all"] = "active", source: Optional[str] = None,
              contains: Optional[str] = None, limit_rows: int = 200) -> Dict[str, Any]:
    """Sallyport bans with reason, source (manual/auto), who created them, expiry and hit counts."""
    now = utcnow()
    with db.scope() as s:
        q = select(Ban)
        if scope == "active":
            q = q.where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))
        elif scope == "expired":
            q = q.where(Ban.expires_at <= now)
        if source:
            q = q.where(Ban.source == source)
        if contains:
            q = q.where(or_(Ban.cidr.ilike(f"%{contains}%"), Ban.reason.ilike(f"%{contains}%")))
        data = [{"cidr": b.cidr, "reason": b.reason, "source": b.source, "created_by": b.created_by,
                 "created_at": b.created_at, "expires_at": b.expires_at, "hits": b.hits}
                for b in s.execute(q.order_by(Ban.created_at.desc()).limit(limit(limit_rows, 200))).scalars()]
    return {"count": len(data), "bans": data}


@tool("Reload ban list", read_only=False, idempotent=True)
def sync_bans() -> Dict[str, Any]:
    """Ask the agent to rewrite the ban files from the database and reload nginx (no other config changes)."""
    return _sync()


@tool("Exploit shield rules")
def exploit_rules() -> Dict[str, Any]:
    """All built-in exploit rules (group, CVE, which of path/raw/headers they inspect), whether each is enabled,
    their 7-day hits, the custom patterns and the shield settings."""
    st = _settings()
    off = set(st.get("security.exploit_disabled") or [])
    try:
        hits = queries.exploit_hits()
    except Exception:
        hits = {}
    rules = [{"id": r.id, "group": r.group, "name": r.name, "cve": r.cve, "enabled": r.id not in off,
              "targets": [t for t in ("path", "raw", "headers") if getattr(r, t)], "hits_7d": hits.get(r.id, {}).get("n", 0)}
             for r in exploits.RULES]
    custom = [{"id": f"custom-{i}", "pattern": rx, "hits_7d": hits.get(f"custom-{i}", {}).get("n", 0)}
              for i, rx in enumerate(st.get("security.exploit_extra") or [], 1)]
    return {"shield_enabled": st.get("security.exploit_shield"), "first_hit_ban_minutes": st.get("autoban.exploit_ban_minutes"),
            "groups": exploits.GROUPS, "rules": rules, "custom": custom}


def _put(values: Dict[str, Any], action: str) -> Dict[str, Any]:
    with db.scope() as s:
        current = settings_mod.get_all(s)
        changed = {k: val for k, val in values.items() if current.get(k) != val}
        for k, val in changed.items():
            settings_mod.put(s, k, val)
        render = [k for k in changed if not k.startswith(LIVE_PREFIXES)]
        if render:
            settings_mod.bump_generation(s)
    if changed:
        audit(action, "", {"changed": changed})
    return {"changed": changed, "needs_apply": bool(render),
            "next": "Run config_preview then config_apply to load it" if render else "Picked up live within a minute"}


@tool("Enable/disable exploit rules", read_only=False, enable="Rule ids to switch on", disable="Rule ids to switch off")
def set_exploit_rules(enable: Optional[List[str]] = None, disable: Optional[List[str]] = None) -> Dict[str, Any]:
    """Switch built-in exploit rules on or off (needs config_apply to take effect)."""
    ids = {r.id for r in exploits.RULES}
    bad = [r for r in (enable or []) + (disable or []) if r not in ids]
    if bad:
        raise ToolError(f"Unknown rule id(s): {', '.join(bad)}")
    off = set(_settings().get("security.exploit_disabled") or [])
    off = (off | set(disable or [])) - set(enable or [])
    return _put({"security.exploit_disabled": [r.id for r in exploits.RULES if r.id in off]}, "settings.exploits")


@tool("Exploit shield settings", read_only=False, enabled="Shield on/off",
      first_hit_ban_minutes="First-hit ban length; 0 = drop without banning")
def set_exploit_shield(enabled: Optional[bool] = None, first_hit_ban_minutes: Optional[int] = None) -> Dict[str, Any]:
    """Turn the global exploit shield on/off and set the first-hit ban length."""
    vals: Dict[str, Any] = {}
    if enabled is not None:
        vals["security.exploit_shield"] = enabled
    if first_hit_ban_minutes is not None:
        vals["autoban.exploit_ban_minutes"] = v.int_range(first_hit_ban_minutes, 0, 525600, "First ban")
    if not vals:
        raise ToolError("Nothing to change")
    return _put(vals, "settings.exploits")


def _replay(pattern: str, since: str, cap: int) -> Dict[str, Any]:
    rx = re.compile(pattern, re.I)
    data = rows(f"SELECT id, ts, host(client_ip) AS ip, host, method, path, query, status, blocked "
                f"FROM http_requests WHERE ts >= :since ORDER BY id DESC LIMIT {int(cap)}", {"since": since_ts(since)})
    hits = [r for r in data if rx.search((r["path"] or "") + ("?" + r["query"] if r.get("query") else ""))]
    ok_status = [r for r in hits if r["blocked"] is None and 200 <= int(r["status"] or 0) < 400]
    return {"scanned": len(data), "matches": len(hits), "distinct_ips": len({r["ip"] for r in hits}),
            "hosts": sorted({r["host"] or "" for r in hits})[:30],
            "matches_answered_2xx_3xx": len(ok_status), "samples": hits[:15], "legit_looking_samples": ok_status[:10]}


@tool("Test exploit pattern", pattern="Regex as it would be added (matched case-insensitively on the raw request)",
      since="Replay window over logged traffic", max_scan="Most rows to replay")
def test_exploit_pattern(pattern: str, since: str = "7d", max_scan: int = 300000) -> Dict[str, Any]:
    """Validate a candidate custom exploit pattern the way the panel does (rejects patterns matching ordinary
    requests) and replay it over logged traffic: how many requests/IPs it would have dropped-and-banned, and
    which matches got 2xx/3xx answers (likely real users: do not add)."""
    try:
        exploits.clean_extra([pattern])
        valid, err = True, ""
    except v.ValidationError as exc:
        valid, err = False, str(exc)
    out = {"valid": valid, "error": err}
    if valid:
        out["replay"] = _replay(pattern, since, max(1000, min(int(max_scan), 2_000_000)))
    return out


@tool("Test a request against rules", path="Decoded path, e.g. /.env", raw="Raw request URI with query string",
      headers="Header text in Sallyport's HEADER_SOURCE format (mw=... ua=... ref=...)")
def test_request(path: str = "", raw: str = "", headers: str = "") -> Dict[str, Any]:
    """Which built-in exploit rule (if any) nginx would match for this request, and whether it is on the probe
    list. Custom patterns are tested against raw."""
    from .. import bots
    st = _settings()
    rid = exploits.match(path=path, raw=raw or path, headers=headers)
    custom = [f"custom-{i}" for i, rx in enumerate(st.get("security.exploit_extra") or [], 1)
              if re.search(rx, raw or path, re.I)]
    return {"rule": rid, "rule_name": exploits.label(rid) if rid else None,
            "rule_disabled": rid in (st.get("security.exploit_disabled") or []) if rid else None,
            "custom_matches": custom, "probe_path": bots.is_probe(path)}


@tool("Add custom exploit patterns", read_only=False, patterns="Regexes to add", replay_since="Replay window for the safety check",
      allow_legit_hits="Add even if replay finds 2xx/3xx answers")
def add_exploit_patterns(patterns: List[str], replay_since: str = "7d", allow_legit_hits: bool = False) -> Dict[str, Any]:
    """Add custom exploit-shield patterns (first hit = drop + ban). Each is validated and replayed over recent
    traffic first; patterns that matched requests answered 2xx/3xx are refused unless allow_legit_hits.
    Needs config_apply."""
    current = list(_settings().get("security.exploit_extra") or [])
    report = {}
    for p in patterns:
        t = test_exploit_pattern(p, replay_since, 200000)
        report[p] = t
        if not t["valid"]:
            raise ToolError(f"{p}: {t['error']}")
        if t["replay"]["matches_answered_2xx_3xx"] and not allow_legit_hits:
            raise ToolError(f"{p} matched {t['replay']['matches_answered_2xx_3xx']} requests that got 2xx/3xx; "
                            f"check legit_looking_samples with test_exploit_pattern or pass allow_legit_hits")
    try:
        merged = exploits.clean_extra(current + list(patterns))
    except v.ValidationError as exc:
        raise ToolError(str(exc)) from None
    res = _put({"security.exploit_extra": merged}, "settings.exploits")
    res["replay"] = {p: r.get("replay", {}).get("matches") for p, r in report.items()}
    return res


@tool("Remove custom exploit patterns", read_only=False, patterns="Exact patterns or ids like custom-2")
def remove_exploit_patterns(patterns: List[str]) -> Dict[str, Any]:
    """Remove custom exploit patterns (by exact text or custom-N id). Needs config_apply."""
    current = list(_settings().get("security.exploit_extra") or [])
    drop = set()
    for p in patterns:
        if p.startswith("custom-") and p[7:].isdigit() and 0 < int(p[7:]) <= len(current):
            drop.add(current[int(p[7:]) - 1])
        elif p in current:
            drop.add(p)
        else:
            raise ToolError(f"Not found: {p}")
    return _put({"security.exploit_extra": [c for c in current if c not in drop]}, "settings.exploits")


@tool("Get settings", prefix="Key prefix, e.g. autoban., security., geo.; empty = all")
def get_settings(prefix: str = "") -> Dict[str, Any]:
    """Current Sallyport settings (defaults merged with stored values). Sealed secrets are hidden."""
    st = _settings()
    return {k: ("<sealed>" if k.endswith("_sealed") and val else val) for k, val in sorted(st.items())
            if k.startswith(prefix)}


@tool("Change a setting", read_only=False, destructive=True, key="Setting key (see get_settings)",
      value_json="New value as JSON, e.g. 10, true, \"444\", [\"10.0.0.0/8\"]",
      confirm_admin="Required for admin.* keys (can lock you out of the panel)")
def update_setting(key: str, value_json: str, confirm_admin: bool = False) -> Dict[str, Any]:
    """Change one Sallyport setting with type checks (CIDR lists and exploit patterns are validated).
    Agent-owned keys are refused. Rendered settings need config_apply; autoban.* and logs.* apply live."""
    if key not in settings_mod.DEFAULTS or key in settings_mod.AGENT_OWNED or key.endswith("_sealed"):
        raise ToolError(f"{key} is unknown or not writable")
    if key.startswith("admin.") and not confirm_admin:
        raise ToolError("admin.* settings control panel access; pass confirm_admin=true")
    try:
        value = json.loads(value_json)
    except ValueError:
        raise ToolError("value_json is not valid JSON") from None
    default = settings_mod.DEFAULTS[key]
    try:
        if key.endswith("_cidrs"):
            value = v.cidrs(value)
            if key == "admin.allowed_cidrs" and not value:
                raise ToolError("An empty admin allowlist locks everyone out")
        elif key == "security.exploit_extra":
            value = exploits.clean_extra(value)
        elif key == "security.exploit_disabled":
            ids = {r.id for r in exploits.RULES}
            if not isinstance(value, list) or any(x not in ids for x in value):
                raise ToolError("security.exploit_disabled must be a list of rule ids")
        elif isinstance(default, bool):
            if not isinstance(value, bool):
                raise ToolError(f"{key} must be true or false")
        elif isinstance(default, int) and default is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ToolError(f"{key} must be an integer")
        elif isinstance(default, str):
            if not isinstance(value, str):
                raise ToolError(f"{key} must be a string")
            v.no_ctrl(value, key, 1024)
        elif isinstance(default, list) and not isinstance(value, list):
            raise ToolError(f"{key} must be a list")
    except v.ValidationError as exc:
        raise ToolError(str(exc)) from None
    return _put({key: value}, "settings.mcp")


def _host_row(h: Host) -> Dict[str, Any]:
    cert = h.certificate
    return {
        "id": h.id, "name": h.name, "domains": h.domains, "enabled": h.enabled, "tls_mode": h.tls_mode,
        "certificate": {"name": cert.name, "status": cert.status, "not_after": cert.not_after} if cert else None,
        **{f: getattr(h, f) for f in HOST_FIELDS if f != "enabled"},
        "tunnel": h.tunnel, "maintenance": bool((h.maintenance or {}).get("enabled")),
        "locations": [{"id": l.id, "path": l.path, "match_type": l.match_type, "action": l.action,
                       "upstream": l.upstream.name if l.upstream else None, "allow_cidrs": l.allow_cidrs,
                       "enabled": l.enabled} for l in h.locations],
    }


@tool("List hosts")
def list_hosts() -> List[Dict[str, Any]]:
    """Managed hosts with domains, TLS mode and certificate, every security switch (probe shield, bot blocking,
    rate limit, multipart block, HSTS, geo, allow/deny lists, tunnel-only) and their paths."""
    with db.scope() as s:
        return [_host_row(h) for h in s.execute(select(Host).order_by(Host.name)).scalars()]


@tool("Host security review", since="Traffic window used to weigh findings")
def host_security_review(since: str = "7d") -> Dict[str, Any]:
    """Flag weak settings per host, weighted by what attackers actually sent it: probe shield or scanner
    blocking off, no rate limit, no HSTS/HTTPS redirect, TLS off, tunnel host reachable directly, admin-like
    paths (wp-login, /admin, xmlrpc) without an IP allowlist, multipart open, expiring certificates."""
    t = since_ts(since)
    traffic = {r["host"]: r for r in rows(
        "SELECT host, count(*) AS n, count(*) FILTER (WHERE rule IS NOT NULL OR blocked = 'probe') AS attacks, "
        "count(*) FILTER (WHERE method = 'POST' AND path ~* '(wp-login|xmlrpc|/login|/admin)') AS login_posts "
        "FROM http_requests WHERE ts >= :since GROUP BY host", {"since": t})}
    out = []
    with db.scope() as s:
        for h in s.execute(select(Host).order_by(Host.name)).scalars():
            f: List[str] = []
            if not h.probe_shield:
                f.append("probe shield off")
            if not h.bot_block_scanners:
                f.append("scanner user-agents not blocked")
            if not h.rate_limit_rps:
                f.append("no rate limit")
            if h.tls_mode == "none" and not (h.tunnel and h.tunnel_only):
                f.append("TLS off (plain HTTP)" + (" on the direct path; tunnel traffic is TLS at Cloudflare" if h.tunnel else ""))
            elif h.tls_mode == "terminate":
                if not h.force_https:
                    f.append("HTTP not redirected to HTTPS")
                if not h.hsts:
                    f.append("HSTS off")
            if not h.security_headers:
                f.append("security headers off")
            if h.tunnel and not h.tunnel_only:
                f.append("tunnel host also reachable directly (tunnel_only off: bypasses Cloudflare WAF)")
            if not h.block_multipart:
                f.append("multipart uploads allowed (PHP2Shell-style body attacks pass nginx)")
            for l in h.locations:
                if re.search(r"wp-login|wp-admin|xmlrpc|/admin|phpmyadmin", l.path or "", re.I) and not l.allow_cidrs:
                    f.append(f"admin-like path {l.path} has no IP allowlist")
            c = h.certificate
            if c and c.not_after and (c.not_after - utcnow()).days < 21:
                f.append(f"certificate {c.name} expires {c.not_after:%Y-%m-%d}")
            hosts_traffic = [traffic.get(d) for d in (h.domains or []) if traffic.get(d)]
            tr = {"requests": sum(x["n"] for x in hosts_traffic), "attacks": sum(x["attacks"] for x in hosts_traffic),
                  "login_posts": sum(x["login_posts"] for x in hosts_traffic)}
            out.append({"host": h.name, "id": h.id, "domains": h.domains, "enabled": h.enabled, "findings": f,
                        "traffic": tr})
    out.sort(key=lambda r: (-r["traffic"]["attacks"], -len(r["findings"])))
    return {"window_start": t, "hosts": out}


def _find_host(s: Any, host: str) -> Host:
    hs = list(s.execute(select(Host)).scalars())
    for h in hs:
        if str(h.id) == str(host) or h.name == host or host in (h.domains or []):
            return h
    raise ToolError(f"No host matches {host}")


@tool("Change host security", read_only=False, destructive=True, host="Host id, name or one of its domains",
      changes_json="JSON object of fields to set, e.g. {\"rate_limit_rps\": 10, \"block_multipart\": true}")
def update_host_security(host: str, changes_json: str) -> Dict[str, Any]:
    """Change security fields on a host: enabled, force_https, hsts, probe_shield, bot_block_* , block_multipart,
    security_headers, tunnel_only, rate_limit_rps/burst, allow_cidrs, deny_cidrs, client_max_body_size,
    geo_mode (inherit|off|policy), geo_policy_id. Needs config_apply."""
    try:
        changes = json.loads(changes_json)
    except ValueError:
        raise ToolError("changes_json is not valid JSON") from None
    if not isinstance(changes, dict) or not changes:
        raise ToolError("changes_json must be a non-empty object")
    for k, val in changes.items():
        if k not in HOST_FIELDS:
            raise ToolError(f"{k} is not a host security field ({', '.join(HOST_FIELDS)})")
        if k in ("allow_cidrs", "deny_cidrs"):
            try:
                changes[k] = v.cidrs(val)
            except v.ValidationError as exc:
                raise ToolError(str(exc)) from None
        elif k == "geo_mode" and val not in ("inherit", "off", "policy"):
            raise ToolError("geo_mode must be inherit, off or policy")
        elif k == "client_max_body_size" and val is not None:
            changes[k] = v.size(val)
        elif not isinstance(val, HOST_FIELDS[k]) or (HOST_FIELDS[k] is int and isinstance(val, bool)):
            raise ToolError(f"{k} has the wrong type")
    with db.scope() as s:
        h = _find_host(s, host)
        before = {k: getattr(h, k) for k in changes}
        for k, val in changes.items():
            setattr(h, k, val)
        settings_mod.bump_generation(s)
        name = h.name
    audit("host.update", name, {"before": before, "after": changes})
    return {"host": name, "before": before, "after": changes, "next": "config_preview then config_apply"}


@tool("Restrict a path by IP", read_only=False, destructive=True, host="Host id, name or domain",
      path="Path, e.g. /wp-login.php", match_type="prefix or exact", cidrs="Allowed IPs/CIDRs; empty list removes the restriction")
def set_path_allowlist(host: str, path: str, cidrs: List[str], match_type: Literal["prefix", "exact"] = "prefix") -> Dict[str, Any]:
    """Limit a path on a host to given addresses (others get 403/444 and count towards probe bans). Updates an
    existing path, or creates one that copies the host's '/' route. Needs config_apply."""
    try:
        allow = v.cidrs(cidrs)
        path = v.location_path(path, match_type)
    except v.ValidationError as exc:
        raise ToolError(str(exc)) from None
    with db.scope() as s:
        h = _find_host(s, host)
        loc = next((l for l in h.locations if l.path == path and l.match_type == match_type), None)
        created = loc is None
        if created:
            root = next((l for l in h.locations if l.path == "/" and l.match_type == "prefix"), None)
            if root is None:
                raise ToolError("Host has no '/' route to copy; add the path in the panel")
            loc = Location(host_id=h.id, path=path, match_type=match_type)
            for f in ("action", "upstream_id", "path_mode", "upstream_path", "upstream_host", "redirect_url",
                      "redirect_code", "return_code", "return_body", "websocket", "preserve_host", "connect_timeout",
                      "read_timeout", "send_timeout", "buffering", "client_max_body_size", "request_headers",
                      "response_headers", "maintenance_bypass"):
                setattr(loc, f, getattr(root, f))
            loc.sort_order, loc.enabled = 50, True
            s.add(loc)
        loc.allow_cidrs = allow
        settings_mod.bump_generation(s)
        name = h.name
    audit("location.update" if not created else "location.create", f"{name}{path}", {"allow_cidrs": allow})
    return {"host": name, "path": path, "match_type": match_type, "created": created, "allow_cidrs": allow,
            "next": "config_preview then config_apply"}


@tool("Geo policies")
def geo_policies() -> List[Dict[str, Any]]:
    """Geo-blocking policies (allow-only or block lists) and which hosts use them."""
    with db.scope() as s:
        hosts = list(s.execute(select(Host)).scalars())
        return [{"id": p.id, "name": p.name, "mode": p.mode, "countries": p.countries,
                 "hosts": [h.name for h in hosts if h.geo_mode == "policy" and h.geo_policy_id == p.id]}
                for p in s.execute(select(GeoPolicy).order_by(GeoPolicy.name)).scalars()]


@tool("Preview pending config")
def config_preview() -> Dict[str, Any]:
    """Render the configuration from the database, diff it against the live nginx config and run nginx -t on
    the staged copy. Nothing is changed."""
    return _agent("preview", timeout=180)


@tool("Apply config", read_only=False, destructive=True, summary="Revision note")
def config_apply(summary: str = "applied via MCP") -> Dict[str, Any]:
    """Render, validate (nginx -t), swap atomically, reload, verify and auto-rollback on failure. Creates a
    revision that config_rollback can restore."""
    return _agent("apply", {"summary": summary[:500]}, timeout=600)


@tool("Config revisions", limit_rows="Rows")
def config_revisions(limit_rows: int = 20) -> List[Dict[str, Any]]:
    """Recent applies with status (applied/failed/rolled_back), who made them, summary and nginx -t output."""
    with db.scope() as s:
        return [{"id": r.id, "created_at": r.created_at, "created_by": r.created_by, "status": r.status,
                 "generation": r.generation, "summary": r.summary, "files": len(r.files or {}),
                 "test_output": (r.test_output or "")[-1500:]}
                for r in s.execute(select(ConfigRevision).order_by(ConfigRevision.id.desc())
                                   .limit(limit(limit_rows, 20))).scalars()]


@tool("Roll back config", read_only=False, destructive=True, revision_id="Revision to restore")
def config_rollback(revision_id: int) -> Dict[str, Any]:
    """Restore the nginx files of an earlier revision (validated and reloaded like an apply)."""
    return _agent("rollback", {"revision_id": int(revision_id)}, timeout=600)


@tool("Sallyport status")
def sallyport_status() -> Dict[str, Any]:
    """Agent status: version, nginx state and version, SELinux mode, firewalld, nginx listeners, conflicting
    services, geo database state, recent SELinux denials, plus pending-change state."""
    res = _agent("status", timeout=60)
    st = _settings()
    res["config_generation"] = st.get("config.generation")
    res["applied_generation"] = st.get("config.applied_generation")
    res["pending_changes"] = res["config_generation"] != res["applied_generation"]
    return res
