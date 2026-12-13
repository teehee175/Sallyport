"""Traffic and threat analysis over Sallyport's log database and raw nginx logs."""
from __future__ import annotations

import collections
import datetime as dt
import ipaddress
import json
import re
from typing import Any, Dict, List, Literal, Optional

from sqlalchemy import or_, select

from .. import bots, db, exploits, paths
from .. import settings as settings_mod
from ..db.models import Ban, utcnow
from ..web import queries
from . import extra_rules
from .common import limit, one, rows, since_ts
from .protocol import ToolError, tool

COLUMNS = ("id, ts, host(client_ip) AS ip, host, route, method, scheme, path, query, status, bytes_sent, request_time, "
           "upstream_addr, upstream_status, country, city, asn, as_org, user_agent, is_bot, bot_name, bot_category, "
           "bot_score, referer, blocked, rule, via, tls_protocol, http_version")
FIELDS = ("ip", "host", "route", "method", "path", "status", "country", "asn", "as_org", "user_agent", "bot_name",
          "bot_category", "blocked", "rule", "via", "referer_host", "upstream_addr", "upstream_status", "tls_protocol",
          "http_version", "browser", "os", "device_type", "city")
MALICIOUS = "(rule IS NOT NULL OR blocked IN ('exploit','probe','ban','bot','malformed','catchall','allowlist'))"
_COMPILED = [(r, re.compile(r["pattern"], re.I)) for r in extra_rules.RULES]
_BRUTE = re.compile(extra_rules.BRUTEFORCE_PATHS, re.I)
_STATIC = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|map|mp4|webm)$", re.I)
COMMON_PATH_IPS = 3


def active_bans() -> List[Dict[str, Any]]:
    now = utcnow()
    with db.scope() as s:
        out = []
        for b in s.execute(select(Ban).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))).scalars():
            out.append({"cidr": b.cidr, "source": b.source, "reason": b.reason, "expires_at": b.expires_at})
        return out


def _ban_index() -> List[Any]:
    out = []
    for b in active_bans():
        try:
            out.append((ipaddress.ip_network(b["cidr"], strict=False), b))
        except ValueError:
            pass
    return out


def ban_for(ip: str, index: Optional[List[Any]] = None) -> Optional[Dict[str, Any]]:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net, b in index if index is not None else _ban_index():
        if a.version == net.version and a in net:
            return b
    return None


def exempt_reason(ip: str, st: Dict[str, Any]) -> Optional[str]:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    for key in ("autoban.exempt_cidrs", "admin.allowed_cidrs"):
        for n in st.get(key) or []:
            try:
                if a in ipaddress.ip_network(n, strict=False):
                    return f"{key} ({n})"
            except (ValueError, TypeError):
                pass
    return None


def _settings() -> Dict[str, Any]:
    with db.scope() as s:
        return settings_mod.get_all(s)


@tool("Traffic overview",
      since="Window start: 15m, 24h, 7d or ISO time", host="Only this host (FQDN as logged)")
def traffic_overview(since: str = "24h", host: Optional[str] = None) -> Dict[str, Any]:
    """Headline numbers for the window: requests, unique IPs, blocked counts by reason, top hosts, countries,
    exploit rules hit, top attacking IPs, current ban counts and whether config changes are pending."""
    t = since_ts(since)
    p = {"since": t, "host": host}
    hw = " AND host = :host" if host else ""
    st = _settings()
    bans = active_bans()
    return {
        "window_start": t,
        "summary": queries.summary(t, host),
        "blocked_by_reason": rows(f"SELECT coalesce(blocked,'allowed') AS reason, count(*) AS n, "
                                  f"count(DISTINCT client_ip) AS ips FROM http_requests WHERE ts >= :since{hw} "
                                  f"GROUP BY 1 ORDER BY n DESC", p),
        "status_classes": queries.status_classes(t, host),
        "top_hosts": queries.top("host", t, None, 10, distinct_ips=True) if not host else [],
        "top_countries": queries.top("country", t, host, 10),
        "exploit_rules": rows(f"SELECT rule, count(*) AS n, count(DISTINCT client_ip) AS ips, max(ts) AS last "
                              f"FROM http_requests WHERE ts >= :since AND rule IS NOT NULL{hw} "
                              f"GROUP BY rule ORDER BY n DESC LIMIT 15", p),
        "top_malicious_ips": rows(f"SELECT host(client_ip) AS ip, max(country) AS country, max(as_org) AS as_org, "
                                  f"count(*) AS n, count(DISTINCT path) AS paths, array_agg(DISTINCT blocked) AS reasons "
                                  f"FROM http_requests WHERE ts >= :since AND {MALICIOUS}{hw} "
                                  f"GROUP BY client_ip ORDER BY n DESC LIMIT 15", p),
        "streams": one("SELECT count(*) AS sessions, count(DISTINCT client_ip) AS ips FROM stream_sessions "
                       "WHERE ts >= :since", p),
        "bans_active": {"total": len(bans), "auto": sum(b["source"] == "auto" for b in bans),
                        "manual": sum(b["source"] == "manual" for b in bans)},
        "exploit_shield": st.get("security.exploit_shield"),
        "autoban_enabled": st.get("autoban.enabled"),
        "config_pending": int(st.get("config.generation") or 0) != int(st.get("config.applied_generation") or 0),
    }


@tool("Search HTTP requests",
      since="Window start: 15m, 24h, 7d or ISO time", until="Window end (ISO time or span ago); default now",
      ip="Client IP", cidr="Client subnet, e.g. 203.0.113.0/24", host="Host header (exact)",
      path_contains="Case-insensitive substring of the path", path_regex="PostgreSQL regex on path (case-insensitive)",
      status="Exact status", status_min="Status >= this", status_max="Status <= this", method="HTTP method",
      blocked="Block reason (ban, exploit, probe, bot, catchall, malformed, allowlist) or 'any' / 'none'",
      rule="Exploit rule id", country="ISO country code", asn="AS number", user_agent_contains="UA substring",
      bot="true = bots only, false = humans only", via="'tunnel' or 'direct'", limit="Rows (capped by config)",
      oldest_first="Sort ascending instead of newest first")
def search_requests(since: str = "24h", until: Optional[str] = None, ip: Optional[str] = None,
                    cidr: Optional[str] = None, host: Optional[str] = None, path_contains: Optional[str] = None,
                    path_regex: Optional[str] = None, status: Optional[int] = None, status_min: Optional[int] = None,
                    status_max: Optional[int] = None, method: Optional[str] = None, blocked: Optional[str] = None,
                    rule: Optional[str] = None, country: Optional[str] = None, asn: Optional[int] = None,
                    user_agent_contains: Optional[str] = None, bot: Optional[bool] = None, via: Optional[str] = None,
                    limit_rows: int = 100, oldest_first: bool = False) -> Dict[str, Any]:
    """Filter the enriched access log (PostgreSQL http_requests). Every filter is optional and combined with AND.
    Rows carry geo/ASN, bot verdict, block reason and exploit rule."""
    w, p = ["ts >= :since"], {"since": since_ts(since)}
    if until:
        w.append("ts <= :until")
        p["until"] = since_ts(until)
    simple = {"host": host, "status": status, "rule": rule, "asn": asn}
    for k, val in simple.items():
        if val is not None:
            w.append(f"{k} = :{k}")
            p[k] = val
    if ip:
        w.append("client_ip = CAST(:ip AS inet)")
        p["ip"] = ip
    if cidr:
        w.append("client_ip <<= CAST(:cidr AS inet)")
        p["cidr"] = cidr
    if path_contains:
        w.append("path ILIKE :pc")
        p["pc"] = "%" + path_contains.replace("%", r"\%").replace("_", r"\_") + "%"
    if path_regex:
        w.append("path ~* :pr")
        p["pr"] = path_regex
    if status_min is not None:
        w.append("status >= :smin")
        p["smin"] = status_min
    if status_max is not None:
        w.append("status <= :smax")
        p["smax"] = status_max
    if method:
        w.append("method = :method")
        p["method"] = method.upper()
    if blocked == "any":
        w.append("blocked IS NOT NULL")
    elif blocked == "none":
        w.append("blocked IS NULL")
    elif blocked:
        w.append("blocked = :blocked")
        p["blocked"] = blocked
    if country:
        w.append("country = :country")
        p["country"] = country.upper()
    if user_agent_contains:
        w.append("user_agent ILIKE :ua")
        p["ua"] = "%" + user_agent_contains + "%"
    if bot is not None:
        w.append("is_bot = :bot")
        p["bot"] = bot
    if via == "tunnel":
        w.append("via = 'tunnel'")
    elif via == "direct":
        w.append("via IS NULL")
    n = limit(limit_rows, 100)
    where = " AND ".join(w)
    total = one(f"SELECT count(*) AS n FROM http_requests WHERE {where}", p)["n"]
    data = rows(f"SELECT {COLUMNS} FROM http_requests WHERE {where} ORDER BY id {'ASC' if oldest_first else 'DESC'} "
                f"LIMIT {n}", p)
    return {"matched": total, "returned": len(data), "rows": data}


@tool("Top values",
      field="Column to group by", since="Window start", host="Only this host",
      scope="all, blocked (any block reason) or allowed", limit_rows="How many groups")
def top_values(field: Literal[FIELDS], since: str = "24h", host: Optional[str] = None,
               scope: Literal["all", "blocked", "allowed", "malicious"] = "all", limit_rows: int = 20) -> Dict[str, Any]:
    """Count requests and distinct IPs per value of a field (e.g. path, user_agent, asn) in the window."""
    if field not in FIELDS:
        raise ToolError(f"field must be one of {', '.join(FIELDS)}")
    col = "host(client_ip)" if field == "ip" else field
    w = ["ts >= :since"]
    if host:
        w.append("host = :host")
    w.append({"blocked": "blocked IS NOT NULL", "allowed": "blocked IS NULL", "malicious": MALICIOUS}.get(scope, "TRUE"))
    sql = (f"SELECT {col} AS value, count(*) AS n, count(DISTINCT client_ip) AS ips, max(ts) AS last "
           f"FROM http_requests WHERE {' AND '.join(w)} GROUP BY 1 ORDER BY n DESC LIMIT {limit(limit_rows, 20)}")
    return {"field": field, "scope": scope, "rows": rows(sql, {"since": since_ts(since), "host": host})}


@tool("Traffic over time", since="Window start", host="Only this host", bucket_minutes="Bucket size in minutes")
def traffic_timeseries(since: str = "24h", host: Optional[str] = None, bucket_minutes: int = 60) -> List[Dict[str, Any]]:
    """Requests per time bucket split into total / blocked / errors, to spot attack waves and outages."""
    b = max(1, int(bucket_minutes)) * 60
    hw = " AND host = :host" if host else ""
    return rows(f"SELECT to_timestamp(floor(extract(epoch FROM ts) / {b}) * {b}) AS bucket, count(*) AS requests, "
                f"count(*) FILTER (WHERE blocked IS NOT NULL) AS blocked, "
                f"count(*) FILTER (WHERE rule IS NOT NULL) AS exploit_hits, "
                f"count(*) FILTER (WHERE status >= 500) AS errors_5xx, count(DISTINCT client_ip) AS ips "
                f"FROM http_requests WHERE ts >= :since{hw} GROUP BY 1 ORDER BY 1",
                {"since": since_ts(since), "host": host})


@tool("IP profile", ip="Client IP address", recent="How many recent requests to include")
def ip_profile(ip: str, recent: int = 25) -> Dict[str, Any]:
    """Everything Sallyport knows about one IP: totals, first/last seen, geo/ASN, rDNS and bot verification,
    hosts/paths/user agents/statuses, block reasons, exploit rules, current ban and whether it is exempt
    from auto-ban, plus its most recent requests."""
    prof = queries.ip_profile(ip)
    prof["rules"] = rows("SELECT rule, count(*) AS n, max(ts) AS last FROM http_requests "
                         "WHERE client_ip = CAST(:ip AS inet) AND rule IS NOT NULL GROUP BY 1 ORDER BY n DESC",
                         {"ip": ip})
    prof["recent"] = rows(f"SELECT {COLUMNS} FROM http_requests WHERE client_ip = CAST(:ip AS inet) "
                          f"ORDER BY id DESC LIMIT {limit(recent, 25)}", {"ip": ip})
    prof["ban"] = ban_for(ip)
    prof["autoban_exempt"] = exempt_reason(ip, _settings())
    with db.scope() as s:
        prof["ban_history"] = [{"cidr": b.cidr, "reason": b.reason, "source": b.source, "created_at": b.created_at,
                                "expires_at": b.expires_at, "hits": b.hits}
                               for b in s.execute(select(Ban).where(Ban.cidr.in_([ip, ip + "/32", ip + "/128"]))).scalars()]
    return prof


@tool("Exploit activity", since="Window start")
def exploit_activity(since: str = "7d") -> Dict[str, Any]:
    """Exploit-shield hits per rule (with group, CVE, IPs, hosts, first/last seen) and the busiest sources."""
    p = {"since": since_ts(since)}
    by_rule = rows("SELECT rule, count(*) AS n, count(DISTINCT client_ip) AS ips, count(DISTINCT host) AS hosts, "
                   "min(ts) AS first, max(ts) AS last FROM http_requests WHERE ts >= :since AND rule IS NOT NULL "
                   "GROUP BY rule ORDER BY n DESC", p)
    meta = {r.id: r for r in exploits.RULES}
    for r in by_rule:
        m = meta.get(r["rule"])
        r["name"] = exploits.label(r["rule"])
        r["group"] = m.group if m else "custom"
        r["cve"] = m.cve if m else ""
    return {
        "by_rule": by_rule,
        "by_asn": rows("SELECT asn, max(as_org) AS as_org, count(*) AS n, count(DISTINCT client_ip) AS ips "
                       "FROM http_requests WHERE ts >= :since AND rule IS NOT NULL GROUP BY asn ORDER BY n DESC LIMIT 15", p),
        "by_country": rows("SELECT country, count(*) AS n, count(DISTINCT client_ip) AS ips FROM http_requests "
                           "WHERE ts >= :since AND rule IS NOT NULL GROUP BY country ORDER BY n DESC LIMIT 15", p),
        "targeted_hosts": rows("SELECT coalesce(host, route) AS host, count(*) AS n FROM http_requests "
                               "WHERE ts >= :since AND rule IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 15", p),
        "samples": rows("SELECT DISTINCT ON (rule) rule, ts, host(client_ip) AS ip, host, method, path, user_agent "
                        "FROM http_requests WHERE ts >= :since AND rule IS NOT NULL ORDER BY rule, id DESC", p),
    }


@tool("Attack sources", since="Window start", group_by="ip, subnet (/24 or /48), asn or country",
      min_requests="Ignore groups with fewer malicious requests", limit_rows="How many groups")
def attack_sources(since: str = "7d", group_by: Literal["ip", "subnet", "asn", "country"] = "subnet",
                   min_requests: int = 5, limit_rows: int = 30) -> Dict[str, Any]:
    """Group malicious traffic (exploit hits, probes, bans, scanner bots, malformed, unknown-host) to find
    campaigns and networks worth a subnet ban. Each group shows how many of its IPs are already banned."""
    key = {"ip": "host(client_ip)",
           "subnet": "CASE WHEN family(client_ip) = 4 THEN host(network(set_masklen(client_ip, 24))) || '/24' "
                     "ELSE host(network(set_masklen(client_ip, 48))) || '/48' END",
           "asn": "asn::text", "country": "country"}[group_by]
    data = rows(f"SELECT {key} AS key, count(*) AS n, count(DISTINCT client_ip) AS ips, max(as_org) AS as_org, "
                f"max(country) AS country, array_agg(DISTINCT host(client_ip)) AS ip_list, "
                f"array_agg(DISTINCT coalesce(rule, blocked)) AS reasons, min(ts) AS first, max(ts) AS last "
                f"FROM http_requests WHERE ts >= :since AND {MALICIOUS} GROUP BY 1 HAVING count(*) >= :mn "
                f"ORDER BY n DESC LIMIT {limit(limit_rows, 30)}", {"since": since_ts(since), "mn": min_requests})
    idx = _ban_index()
    for r in data:
        ips = r.pop("ip_list") or []
        r["ips_banned_now"] = sum(1 for i in ips if ban_for(i, idx))
        r["sample_ips"] = ips[:10]
        if group_by == "subnet":
            r["subnet_banned"] = any(b["cidr"] == r["key"] for _, b in idx)
    return {"group_by": group_by, "groups": data}


def _scan_allowed(t: dt.datetime, host: Optional[str], cap: int) -> List[Dict[str, Any]]:
    hw = " AND host = :host" if host else ""
    return rows(f"SELECT id, ts, host(client_ip) AS ip, host, method, path, query, status, user_agent, http_version "
                f"FROM http_requests WHERE ts >= :since AND blocked IS NULL AND rule IS NULL AND route <> 'admin'{hw} "
                f"ORDER BY id DESC LIMIT {int(cap)}", {"since": t, "host": host})


@tool("Shield gaps", since="Window start", host="Only this host",
      max_scan="Most allowed requests to scan (newest first)", limit_rows="Findings to return")
def shield_gaps(since: str = "24h", host: Optional[str] = None, max_scan: int = 200000,
                limit_rows: int = 100) -> Dict[str, Any]:
    """Find attacks Sallyport let through: scans requests that were NOT blocked against a second, broader rule set
    (SQLi, XSS, traversal, RCE, SSRF, scanners...) and Sallyport's probe list. Findings answered 2xx/3xx are
    flagged as possible exposure. Static assets, and paths the host served 2xx to several different IPs (normal
    site content such as a real WordPress), are left out and counted under suppressed_common_content.
    Use the results to add custom exploit patterns or path allowlists."""
    t = since_ts(since)
    data = _scan_allowed(t, host, max(1000, min(int(max_scan), 2_000_000)))
    findings, by_rule = [], collections.Counter()
    served = collections.defaultdict(set)
    for r in data:
        if 200 <= int(r["status"] or 0) < 300:
            served[(r["host"], r["path"])].add(r["ip"])
    suppressed = collections.Counter()
    for r in data:
        path = r["path"] or ""
        if _STATIC.search(path):
            continue
        uri = (r["path"] or "") + ("?" + r["query"] if r.get("query") else "")
        texts = {"uri": uri, "ua": r["user_agent"] or "",
                 "request": f"{r['method']} {uri} {r.get('http_version') or ''}"}
        texts["any"] = " ".join(texts.values())
        hits = [(rule["id"], rule["name"], rule["severity"]) for rule, rx in _COMPILED
                if rx.search(texts.get(rule["field"], texts["any"]))]
        if bots.is_probe(path):
            hits.append(("SP-PROBE", "Sallyport probe path", "medium"))
        if not hits:
            continue
        for h in hits:
            by_rule[f"{h[0]} {h[1]}"] += 1
        r["matches"] = hits
        r["possible_exposure"] = 200 <= int(r["status"] or 0) < 400
        if r["possible_exposure"] and len(served[(r["host"], path)]) >= COMMON_PATH_IPS:
            suppressed[f"{r['host']}{path}"] += 1
            continue
        findings.append(r)
    findings.sort(key=lambda f: (not f["possible_exposure"], f["id"] * -1))
    return {
        "scanned": len(data),
        "findings": len(findings),
        "possible_exposure": sum(f["possible_exposure"] for f in findings),
        "by_rule": by_rule.most_common(30),
        "rows": findings[:limit(limit_rows, 100)],
        "suppressed_common_content": suppressed.most_common(20),
        "note": "Query strings are only stored when logs.store_query is on" if not any(d.get("query") for d in data) else "",
    }


@tool("Brute-force suspects", since="Window start", min_attempts="Minimum login attempts per IP and host")
def brute_force_suspects(since: str = "24h", min_attempts: int = 15) -> Dict[str, Any]:
    """IPs hammering login/auth endpoints (POSTs or 400/401/403/429 on login-like paths) per host,
    with current ban and exemption state."""
    data = rows("SELECT host(client_ip) AS ip, host, max(country) AS country, max(as_org) AS as_org, count(*) AS n, "
                "count(*) FILTER (WHERE status IN (400,401,403,429)) AS failures, array_agg(DISTINCT path) AS paths, "
                "min(ts) AS first, max(ts) AS last FROM http_requests WHERE ts >= :since AND path ~* :rx "
                "AND (method = 'POST' OR status IN (400,401,403,429)) GROUP BY 1, 2 HAVING count(*) >= :mn "
                "ORDER BY n DESC LIMIT 100",
                {"since": since_ts(since), "rx": extra_rules.BRUTEFORCE_PATHS, "mn": min_attempts})
    idx, st = _ban_index(), _settings()
    for r in data:
        r["paths"] = (r["paths"] or [])[:10]
        r["banned"] = ban_for(r["ip"], idx)
        r["exempt"] = exempt_reason(r["ip"], st)
        r["likely_legit"] = r["failures"] == 0
    return {"suspects": data, "note": "likely_legit = no failed attempts (e.g. your own app/password-manager client)"}


@tool("Scanner suspects", since="Window start", min_paths="Minimum distinct paths per IP",
      min_404="Minimum 404 responses per IP")
def scanner_suspects(since: str = "24h", min_paths: int = 40, min_404: int = 20) -> Dict[str, Any]:
    """IPs walking many distinct paths or collecting many 404s that are not banned yet (content discovery,
    directory brute force, crawlers ignoring robots). Shows why auto-ban did not trigger."""
    data = rows("SELECT host(client_ip) AS ip, max(country) AS country, max(as_org) AS as_org, count(*) AS n, "
                "count(DISTINCT path) AS paths, count(*) FILTER (WHERE status = 404) AS not_found, "
                "count(DISTINCT host) AS hosts, max(bot_name) AS bot_name, max(user_agent) AS user_agent, "
                "min(ts) AS first, max(ts) AS last FROM http_requests WHERE ts >= :since GROUP BY client_ip "
                "HAVING count(DISTINCT path) >= :mp OR count(*) FILTER (WHERE status = 404) >= :m4 "
                "ORDER BY paths DESC LIMIT 100", {"since": since_ts(since), "mp": min_paths, "m4": min_404})
    idx, st = _ban_index(), _settings()
    out = []
    for r in data:
        r["banned"] = ban_for(r["ip"], idx)
        r["exempt"] = exempt_reason(r["ip"], st)
        if r["banned"] is None:
            out.append(r)
    return {"unbanned_suspects": out, "already_banned": len(data) - len(out)}


@tool("Ban candidates", since="Window start", min_malicious="Minimum malicious requests per IP")
def ban_candidates(since: str = "24h", min_malicious: int = 3) -> Dict[str, Any]:
    """IPs with malicious traffic (exploit/probe/bot/unknown-host) that are NOT currently banned, with the reason
    auto-ban skipped them (exempt range, Cloudflare/allowlist, below threshold, expired ban)."""
    data = rows(f"SELECT host(client_ip) AS ip, max(country) AS country, max(as_org) AS as_org, count(*) AS n, "
                f"array_agg(DISTINCT coalesce(rule, blocked)) AS reasons, max(ts) AS last FROM http_requests "
                f"WHERE ts >= :since AND {MALICIOUS} AND blocked IS DISTINCT FROM 'ban' GROUP BY client_ip "
                f"HAVING count(*) >= :mn ORDER BY n DESC LIMIT 300", {"since": since_ts(since), "mn": min_malicious})
    idx, st = _ban_index(), _settings()
    out = []
    for r in data:
        if ban_for(r["ip"], idx):
            continue
        r["exempt"] = exempt_reason(r["ip"], st)
        out.append(r)
    return {"candidates": out[:150], "autoban": {k: v for k, v in st.items() if k.startswith("autoban.")}}


@tool("Errors and upstream health", since="Window start", host="Only this host")
def error_overview(since: str = "24h", host: Optional[str] = None) -> Dict[str, Any]:
    """5xx responses by host and upstream, upstream status codes, slowest hosts and paths. Use to spot
    backends that are down, slow, or failing in ways that may be attack-related."""
    t = since_ts(since)
    p = {"since": t, "host": host}
    hw = " AND host = :host" if host else ""
    return {
        "by_host": rows(f"SELECT host, count(*) AS n, count(*) FILTER (WHERE status >= 500) AS errors_5xx, "
                        f"round(avg(request_time)::numeric, 3) AS avg_s FROM http_requests WHERE ts >= :since "
                        f"AND route NOT IN ('catchall','invalid','admin'){hw} GROUP BY host ORDER BY errors_5xx DESC LIMIT 20", p),
        "by_upstream": rows(f"SELECT upstream_addr, upstream_status, count(*) AS n FROM http_requests WHERE ts >= :since "
                            f"AND (status >= 500 OR upstream_status ~ '^5'){hw} GROUP BY 1, 2 ORDER BY n DESC LIMIT 30", p),
        "slow_paths": rows(f"SELECT host, path, count(*) AS n, round(percentile_cont(0.95) WITHIN GROUP "
                           f"(ORDER BY request_time)::numeric, 3) AS p95_s FROM http_requests WHERE ts >= :since "
                           f"AND request_time IS NOT NULL{hw} GROUP BY 1, 2 HAVING count(*) >= 5 ORDER BY p95_s DESC LIMIT 20", p),
        "latency_by_host": queries.latency_by_host(t) if not host else [],
        "recent_5xx": rows(f"SELECT {COLUMNS} FROM http_requests WHERE ts >= :since AND status >= 500{hw} "
                           f"ORDER BY id DESC LIMIT 20", p),
    }


@tool("Stream sessions", since="Window start", ip="Client IP", port="Listen port", limit_rows="Rows")
def stream_sessions(since: str = "24h", ip: Optional[str] = None, port: Optional[int] = None,
                    limit_rows: int = 100) -> Dict[str, Any]:
    """TCP/UDP stream (port forward and TLS passthrough) sessions, plus per-port and top-IP summaries."""
    w, p = ["ts >= :since"], {"since": since_ts(since)}
    if ip:
        w.append("client_ip = CAST(:ip AS inet)")
        p["ip"] = ip
    if port:
        w.append("listen_port = :port")
        p["port"] = port
    where = " AND ".join(w)
    return {
        "by_port": rows(f"SELECT listen_port, protocol, count(*) AS n, count(DISTINCT client_ip) AS ips, "
                        f"sum(bytes_in + bytes_out) AS bytes FROM stream_sessions WHERE {where} GROUP BY 1, 2 ORDER BY n DESC", p),
        "top_ips": rows(f"SELECT host(client_ip) AS ip, max(country) AS country, max(as_org) AS as_org, count(*) AS n "
                        f"FROM stream_sessions WHERE {where} GROUP BY client_ip ORDER BY n DESC LIMIT 20", p),
        "rows": rows(f"SELECT id, ts, route, protocol, listen_port, host(client_ip) AS ip, country, as_org, status, "
                     f"bytes_in, bytes_out, session_time, upstream_addr, sni FROM stream_sessions WHERE {where} "
                     f"ORDER BY id DESC LIMIT {limit(limit_rows, 100)}", p),
    }


_ERR_LINE = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] (.*)$")
_ERR_CLIENT = re.compile(r"client: ([0-9a-fA-F.:]+)")
_ERR_CATS = {k: re.compile(v, re.I) for k, v in extra_rules.ERROR_LOG_PATTERNS.items()}


@tool("nginx error log", since="Window start (local server time)", level="Minimum level",
      grep="Regex filter", limit_rows="Lines to return")
def nginx_error_log(since: str = "24h", level: Literal["debug", "info", "notice", "warn", "error", "crit"] = "warn",
                    grep: Optional[str] = None, limit_rows: int = 100) -> Dict[str, Any]:
    """Parse /var/log/nginx/error.log: counts per category (rate limiting, upstream failures, TLS handshake
    failures, invalid requests, forbidden by rule, auth failures) and per client, plus the latest lines."""
    order = ["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"]
    min_i = order.index(level)
    t = since_ts(since).astimezone().replace(tzinfo=None)
    rx = re.compile(grep, re.I) if grep else None
    cats, clients, levels, out = collections.Counter(), collections.Counter(), collections.Counter(), []
    try:
        lines = paths.NGINX_ERROR_LOG.read_text(errors="replace").splitlines()
    except OSError as exc:
        raise ToolError(f"Cannot read {paths.NGINX_ERROR_LOG}: {exc}") from None
    for line in lines:
        m = _ERR_LINE.match(line)
        if not m:
            continue
        try:
            ts = dt.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            continue
        lv = m.group(2)
        if ts < t or (lv in order and order.index(lv) < min_i) or (rx and not rx.search(line)):
            continue
        levels[lv] += 1
        for name, crx in _ERR_CATS.items():
            if crx.search(line):
                cats[name] += 1
        c = _ERR_CLIENT.search(line)
        if c:
            clients[c.group(1)] += 1
        out.append(line[:1000])
    return {"file": str(paths.NGINX_ERROR_LOG), "matched": len(out), "levels": dict(levels),
            "categories": dict(cats), "top_clients": clients.most_common(15), "lines": out[-limit(limit_rows, 100):]}


@tool("Raw log tail", kind="http or stream JSON log, or the error log", lines="How many lines",
      grep="Regex filter applied before taking the last lines")
def raw_log_tail(kind: Literal["http", "stream", "error"] = "http", lines: int = 50,
                 grep: Optional[str] = None) -> Dict[str, Any]:
    """Last lines of the live log files, before the collector processes them (useful when the DB lags or to see
    fields the collector does not store)."""
    path = {"http": paths.HTTP_LOG, "stream": paths.STREAM_LOG, "error": paths.NGINX_ERROR_LOG}[kind]
    n = limit(lines, 50)
    rx = re.compile(grep, re.I) if grep else None
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 8 * 1024 * 1024))
            data = fh.read().decode("utf-8", "replace").splitlines()
    except OSError as exc:
        raise ToolError(f"Cannot read {path}: {exc}") from None
    if rx:
        data = [d for d in data if rx.search(d)]
    data = data[-n:]
    if kind != "error":
        parsed = []
        for d in data:
            try:
                parsed.append(json.loads(d))
            except ValueError:
                parsed.append(d)
        return {"file": str(path), "lines": parsed}
    return {"file": str(path), "lines": data}


@tool("Audit log", since="Window start", action="Action prefix, e.g. ban., settings., host., mcp.",
      username="Only this user (collector, mcp, a panel user)", limit_rows="Rows")
def audit_log(since: str = "7d", action: Optional[str] = None, username: Optional[str] = None,
              limit_rows: int = 100) -> Dict[str, Any]:
    """Sallyport's audit trail: panel logins and changes, automatic bans, applies, and every change made through
    this MCP (username 'mcp')."""
    w, p = ["ts >= :since"], {"since": since_ts(since)}
    if action:
        w.append("action LIKE :action")
        p["action"] = action + "%"
    if username:
        w.append("username = :u")
        p["u"] = username
    where = " AND ".join(w)
    return {
        "by_action": rows(f"SELECT action, count(*) AS n FROM audit_log WHERE {where} GROUP BY 1 ORDER BY n DESC", p, "config"),
        "rows": rows(f"SELECT ts, username, ip, action, target, detail FROM audit_log WHERE {where} "
                     f"ORDER BY id DESC LIMIT {limit(limit_rows, 100)}", p, "config"),
    }
