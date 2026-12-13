"""Analytics and traffic queries against the log database (PostgreSQL)."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text

from .. import db
from ..db.models import utcnow

RANGES: Dict[str, Tuple[dt.timedelta, int]] = {
    "1h": (dt.timedelta(hours=1), 60),
    "6h": (dt.timedelta(hours=6), 300),
    "24h": (dt.timedelta(hours=24), 1800),
    "7d": (dt.timedelta(days=7), 3 * 3600),
    "30d": (dt.timedelta(days=30), 12 * 3600),
}


def parse_range(value: Optional[str]) -> Tuple[str, dt.datetime, int]:
    key = value if value in RANGES else "24h"
    span, bucket = RANGES[key]
    return key, utcnow() - span, bucket


# Admin panel requests are logged for auditing but kept out of analytics.
NOT_ADMIN = "route IS DISTINCT FROM 'admin'"
# Requests that never reached a configured host (unknown Host, bare IP, malformed).
NO_HOST = ('catchall', 'invalid', 'admin')


def _where(host: Optional[str], extra: str = "") -> str:
    w = f"ts >= :since AND {NOT_ADMIN}"
    if host:
        w += " AND host = :host"
    if extra:
        w += " AND " + extra
    return w


def _rows(sql: str, params: dict) -> List[Dict[str, Any]]:
    with db.scope("log") as s:
        return [dict(r._mapping) for r in s.execute(text(sql), params)]


def _one(sql: str, params: dict) -> Dict[str, Any]:
    rows = _rows(sql, params)
    return rows[0] if rows else {}


HUMAN = "NOT is_bot AND blocked IS NULL"


def summary(since: dt.datetime, host: Optional[str] = None) -> Dict[str, Any]:
    p = {"since": since, "host": host}
    return _one(
        f"""
        SELECT count(*) AS requests,
               count(DISTINCT client_ip) AS unique_ips,
               count(DISTINCT client_ip) FILTER (WHERE {HUMAN}) AS visitors,
               count(*) FILTER (WHERE {HUMAN}) AS human_requests,
               count(*) FILTER (WHERE is_bot) AS bot_requests,
               count(*) FILTER (WHERE blocked IS NOT NULL) AS blocked,
               count(*) FILTER (WHERE status >= 500) AS errors_5xx,
               count(*) FILTER (WHERE status BETWEEN 400 AND 499) AS errors_4xx,
               coalesce(sum(bytes_sent), 0) AS bytes,
               avg(upstream_time) AS avg_upstream,
               percentile_cont(0.95) WITHIN GROUP (ORDER BY request_time)
                   FILTER (WHERE blocked IS NULL) AS p95
        FROM http_requests WHERE {_where(host)}
        """,
        p,
    )


def timeseries(since: dt.datetime, bucket: int, host: Optional[str] = None) -> List[Dict[str, Any]]:
    p = {"since": since, "host": host, "bucket": bucket}
    return _rows(
        f"""
        SELECT to_timestamp(floor(extract(epoch FROM ts) / :bucket) * :bucket) AS t,
               count(*) FILTER (WHERE {HUMAN}) AS humans,
               count(*) FILTER (WHERE is_bot AND blocked IS NULL) AS bots,
               count(*) FILTER (WHERE blocked IS NOT NULL) AS blocked,
               count(*) FILTER (WHERE status >= 500) AS errors,
               count(DISTINCT client_ip) FILTER (WHERE {HUMAN}) AS visitors
        FROM http_requests WHERE {_where(host)}
        GROUP BY 1 ORDER BY 1
        """,
        p,
    )


def top(field: str, since: dt.datetime, host: Optional[str] = None, limit: int = 10,
        where: str = "", distinct_ips: bool = False) -> List[Dict[str, Any]]:
    allowed = {"host", "path", "country", "device_type", "browser", "os", "referer_host", "bot_category",
               "bot_name", "blocked", "as_org", "accept_language", "status", "method", "tls_protocol",
               "http_version", "route", "city"}
    if field not in allowed:
        raise ValueError(field)
    extra = f"{field} IS NOT NULL" + (f" AND {where}" if where else "")
    ips = ", count(DISTINCT client_ip) AS ips" if distinct_ips else ""
    return _rows(
        f"""
        SELECT {field} AS key, count(*) AS n{ips}
        FROM http_requests WHERE {_where(host, extra)}
        GROUP BY 1 ORDER BY n DESC LIMIT :limit
        """,
        {"since": since, "host": host, "limit": limit},
    )


def status_classes(since: dt.datetime, host: Optional[str] = None) -> List[Dict[str, Any]]:
    return _rows(
        f"""
        SELECT (status / 100)::int * 100 AS key, count(*) AS n
        FROM http_requests WHERE {_where(host)} GROUP BY 1 ORDER BY 1
        """,
        {"since": since, "host": host},
    )


def top_ips(since: dt.datetime, host: Optional[str] = None, limit: int = 15) -> List[Dict[str, Any]]:
    return _rows(
        f"""
        SELECT host(client_ip) AS ip, count(*) AS n, max(country) AS country, max(as_org) AS as_org,
               max(bot_score) AS score, bool_or(is_bot) AS bot,
               count(*) FILTER (WHERE blocked IS NOT NULL) AS blocked
        FROM http_requests WHERE {_where(host)}
        GROUP BY client_ip ORDER BY n DESC LIMIT :limit
        """,
        {"since": since, "host": host, "limit": limit},
    )


def latency_by_host(since: dt.datetime, limit: int = 10) -> List[Dict[str, Any]]:
    return _rows(
        """
        SELECT host AS key, count(*) AS n,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY request_time) AS p50,
               percentile_cont(0.95) WITHIN GROUP (ORDER BY request_time) AS p95
        FROM http_requests
        WHERE ts >= :since AND blocked IS NULL AND upstream_addr IS NOT NULL AND host IS NOT NULL
          AND route NOT IN ('catchall', 'invalid', 'admin')
        GROUP BY host ORDER BY n DESC LIMIT :limit
        """,
        {"since": since, "limit": limit},
    )


def cities(since: dt.datetime, host: Optional[str] = None, limit: int = 15) -> List[Dict[str, Any]]:
    return _rows(
        f"""
        SELECT city AS key, country, count(*) AS n, count(DISTINCT client_ip) AS ips
        FROM http_requests WHERE {_where(host, "city IS NOT NULL AND " + HUMAN)}
        GROUP BY city, country ORDER BY n DESC LIMIT :limit
        """,
        {"since": since, "host": host, "limit": limit},
    )


def entry_points(since: dt.datetime, host: Optional[str] = None) -> List[Dict[str, Any]]:
    return _rows(
        f"""
        SELECT coalesce(nullif(via, ''), 'direct') AS key, count(*) AS n, count(DISTINCT client_ip) AS ips
        FROM http_requests WHERE {_where(host, f"route NOT IN {NO_HOST}")}
        GROUP BY 1 ORDER BY n DESC
        """,
        {"since": since, "host": host},
    )


def tunnel_activity() -> Dict[str, Any]:
    return _one(
        """
        SELECT max(ts) AS last, count(*) FILTER (WHERE ts >= now() - interval '24 hours') AS day
        FROM http_requests WHERE via = 'tunnel' AND ts >= now() - interval '30 days'
        """,
        {},
    )


def exploit_hits() -> Dict[str, Dict[str, Any]]:
    rows = _rows(
        """
        SELECT rule, count(*) AS n, max(ts) AS last, count(DISTINCT client_ip) AS ips
        FROM http_requests WHERE rule IS NOT NULL AND ts >= now() - interval '7 days'
        GROUP BY rule
        """,
        {},
    )
    return {r["rule"]: r for r in rows}


def analytics(range_key: Optional[str], host: Optional[str]) -> Dict[str, Any]:
    key, since, bucket = parse_range(range_key)
    human = HUMAN
    return {
        "range": key,
        "bucket": bucket,
        "summary": summary(since, host),
        "series": timeseries(since, bucket, host),
        "status": status_classes(since, host),
        "hosts": top("host", since, host, 10, f"route NOT IN {NO_HOST}", distinct_ips=True),
        "cities": cities(since, host),
        "entry": entry_points(since, host),
        "paths": top("path", since, host, 15, human),
        "countries": top("country", since, host, 20, distinct_ips=True),
        "devices": top("device_type", since, host, 8, human),
        "browsers": top("browser", since, host, 10, human),
        "os": top("os", since, host, 10, human),
        "referrers": top("referer_host", since, host, 10, human),
        "languages": top("accept_language", since, host, 10, human),
        "bot_categories": top("bot_category", since, host, 12, "is_bot"),
        "bots": top("bot_name", since, host, 15, "is_bot"),
        "blocked": top("blocked", since, host, 10),
        "asns": top("as_org", since, host, 10, distinct_ips=True),
        "tls": top("tls_protocol", since, host, 5),
        "ips": top_ips(since, host),
        "latency": latency_by_host(since),
    }


def hosts_seen(since: dt.datetime) -> List[str]:
    rows = _rows(
        "SELECT host, count(*) AS n FROM http_requests WHERE ts >= :since AND host IS NOT NULL "
        f"AND route NOT IN {NO_HOST} GROUP BY host ORDER BY n DESC LIMIT 100",
        {"since": since},
    )
    return [r["host"] for r in rows]


LOG_FILTERS = {
    "host": "host = :host",
    "ip": "client_ip <<= CAST(:ip AS inet)",
    "country": "country = :country",
    "status": "status = :status",
    "status_class": "status / 100 = :status_class",
    "method": "method = :method",
    "path": "path ILIKE :path",
    "device": "device_type = :device",
    "blocked": "blocked = :blocked",
    "rule": "rule = :rule",
    "route": "route = :route",
}


def _browse_where(filters: Dict[str, str], since: Optional[dt.datetime] = None,
                  until: Optional[dt.datetime] = None, hide_cidrs: Optional[List[str]] = None,
                  upto_id: Optional[int] = None) -> Tuple[List[str], Dict[str, Any]]:
    where = ["TRUE"]
    params: Dict[str, Any] = {}
    if hide_cidrs:
        where.append("NOT (client_ip <<= ANY(CAST(:hide_cidrs AS inet[])))")
        params["hide_cidrs"] = list(hide_cidrs)
    for key, clause in LOG_FILTERS.items():
        val = (filters.get(key) or "").strip()
        if not val:
            continue
        if key == "path":
            val = "%" + val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        if key in ("status", "status_class"):
            try:
                val = int(val)  # type: ignore[assignment]
            except ValueError:
                continue
        where.append(clause)
        params[key] = val
    bot = filters.get("bot")
    if bot == "yes":
        where.append("is_bot")
    elif bot == "no":
        where.append("NOT is_bot")
    if filters.get("blocked_any") == "yes":
        where.append("blocked IS NOT NULL")
    elif filters.get("blocked_any") == "no":
        where.append("blocked IS NULL")
    if not filters.get("route") and filters.get("admin") != "1":
        where.append(NOT_ADMIN)
    if since:
        where.append("ts >= :since")
        params["since"] = since
    if until:
        where.append("ts < :until")
        params["until"] = until
    if upto_id:
        where.append("id <= :upto")
        params["upto"] = upto_id
    return where, params


def browse(filters: Dict[str, str], before_id: Optional[int] = None, limit: int = 100,
           since: Optional[dt.datetime] = None, hide_cidrs: Optional[List[str]] = None,
           until: Optional[dt.datetime] = None, offset: int = 0, upto_id: Optional[int] = None) -> List[Dict[str, Any]]:
    where, params = _browse_where(filters, since, until, hide_cidrs, upto_id)
    params["limit"] = limit
    params["offset"] = max(0, int(offset))
    if before_id:
        where.append("id < :before")
        params["before"] = before_id
    return _rows(
        f"""
        SELECT id, ts, host, route, method, scheme, path, query, status, bytes_sent, request_time,
               upstream_addr, upstream_status, host(client_ip) AS ip, country, city, region, asn, as_org,
               user_agent, browser, browser_version, os, os_version, device_type, device_brand,
               device_model, is_bot, bot_name, bot_category, bot_score, referer, accept_language,
               tls_protocol, http_version, blocked, request_id, via, rule
        FROM http_requests WHERE {' AND '.join(where)}
        ORDER BY id DESC LIMIT :limit OFFSET :offset
        """,
        params,
    )


def browse_count(filters: Dict[str, str], since: Optional[dt.datetime] = None, until: Optional[dt.datetime] = None,
                 hide_cidrs: Optional[List[str]] = None, upto_id: Optional[int] = None) -> int:
    where, params = _browse_where(filters, since, until, hide_cidrs, upto_id)
    return int(_one(f"SELECT count(*) AS n FROM http_requests WHERE {' AND '.join(where)}", params).get("n") or 0)


def browse_streams(filters: Dict[str, str], before_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
    where = ["TRUE"]
    params: Dict[str, Any] = {"limit": limit}
    if filters.get("ip"):
        where.append("client_ip <<= CAST(:ip AS inet)")
        params["ip"] = filters["ip"]
    if filters.get("route"):
        where.append("route = :route")
        params["route"] = filters["route"]
    if before_id:
        where.append("id < :before")
        params["before"] = before_id
    return _rows(
        f"""
        SELECT id, ts, route, protocol, listen_port, host(client_ip) AS ip, country, as_org, status,
               bytes_in, bytes_out, session_time, upstream_addr, sni
        FROM stream_sessions WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT :limit
        """,
        params,
    )


def ip_profile(ip: str) -> Dict[str, Any]:
    p = {"ip": ip}
    stats = _one(
        """
        SELECT count(*) AS requests, min(ts) AS first_seen, max(ts) AS last_seen,
               count(*) FILTER (WHERE blocked IS NOT NULL) AS blocked,
               max(bot_score) AS max_score, bool_or(is_bot) AS bot,
               max(country) AS country, max(region) AS region, max(city) AS city,
               max(asn) AS asn, max(as_org) AS as_org, coalesce(sum(bytes_sent), 0) AS bytes
        FROM http_requests WHERE client_ip = CAST(:ip AS inet)
        """,
        p,
    )

    def grp(field: str, limit: int = 10) -> List[Dict[str, Any]]:
        return _rows(
            f"SELECT {field} AS key, count(*) AS n FROM http_requests WHERE client_ip = CAST(:ip AS inet) "
            f"AND {field} IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT {int(limit)}",
            p,
        )

    intel = _one("SELECT rdns, verified_bot, fake_bot, rdns_checked_at FROM ip_intel WHERE ip = CAST(:ip AS inet)", p)
    streams = _one(
        "SELECT count(*) AS sessions, coalesce(sum(bytes_in + bytes_out), 0) AS bytes "
        "FROM stream_sessions WHERE client_ip = CAST(:ip AS inet)", p)
    return {
        "stats": stats,
        "intel": intel,
        "streams": streams,
        "hosts": grp("host"),
        "paths": grp("path", 15),
        "agents": grp("user_agent", 8),
        "statuses": grp("status"),
        "blocked": grp("blocked"),
    }


def dashboard() -> Dict[str, Any]:
    since = utcnow() - dt.timedelta(hours=24)
    return {
        "summary": summary(since),
        "series": timeseries(since, 3600),
        "hosts": top("host", since, None, 8, f"route NOT IN {NO_HOST}", distinct_ips=True),
        "blocked": top("blocked", since, None, 6),
        "countries": top("country", since, None, 8, HUMAN, distinct_ips=True),
        "recent_blocks": _rows(
            """
            SELECT ts, host(client_ip) AS ip, country, host, path, blocked, bot_name, status
            FROM http_requests WHERE ts >= :since AND blocked IS NOT NULL
              AND blocked NOT IN ('catchall', 'malformed')
            ORDER BY id DESC LIMIT 8
            """,
            {"since": since},
        ),
    }
