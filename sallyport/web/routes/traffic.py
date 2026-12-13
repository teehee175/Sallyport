from __future__ import annotations

import datetime as dt
import ipaddress
from typing import Optional
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import or_, select

from ... import validate as v
from ...db.models import Ban, utcnow
from .. import core, queries

router = APIRouter()

FILTER_KEYS = ("host", "ip", "country", "status", "status_class", "method", "path", "device", "blocked", "rule", "route",
               "bot", "blocked_any", "admin", "hidden")


def _filters(request: Request) -> dict:
    out = {}
    for k in FILTER_KEYS:
        val = (request.query_params.get(k) or "").strip()[:200]
        if not val:
            continue
        if k == "ip":
            try:
                val = v.cidr(val)
            except v.ValidationError:
                continue
        if k == "country":
            val = val.upper()[:2]
        out[k] = val
    return out


PAGE_SIZE = 100


def _local_dt(value: str) -> Optional[dt.datetime]:
    value = (value or "").strip()[:32]
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value).astimezone()
    except ValueError:
        return None


def _page_links(page: int, pages: int) -> list:
    keep = {1, pages} | set(range(max(1, page - 2), min(pages, page + 2) + 1))
    out, prev = [], 0
    for n in sorted(keep):
        if n - prev > 1:
            out.append(None)
        out.append(n)
        prev = n
    return out


@router.get("/traffic")
async def traffic(request: Request):
    core.require(request)
    filters = _filters(request)
    qp = request.query_params
    before = qp.get("before")
    before_id = int(before) if before and before.isdigit() else None
    upto = qp.get("upto")
    upto_id = int(upto) if upto and upto.isdigit() else None
    page = int(qp.get("page")) if (qp.get("page") or "").isdigit() and int(qp.get("page")) > 0 else 1
    rng = qp.get("range") or ""
    since_dt, until_dt = _local_dt(qp.get("from")), _local_dt(qp.get("to"))
    since = since_dt
    if since is None and rng in queries.RANGES:
        since = utcnow() - queries.RANGES[rng][0]
    hide = [] if filters.get("ip") or filters.get("hidden") == "1" else \
        (core.cached_settings().get("logs.hidden_cidrs") or [])
    total, err = 0, None
    try:
        rows = await run_in_threadpool(queries.browse, filters, before_id, PAGE_SIZE, since, hide, until_dt,
                                       (page - 1) * PAGE_SIZE, upto_id)
        if rows and not upto_id and page == 1 and not before_id:
            upto_id = rows[0]["id"]
        total = await run_in_threadpool(queries.browse_count, filters, since, until_dt, hide, upto_id)
    except Exception as exc:
        rows, err = [], str(exc)
    hosts = []
    try:
        hosts = await run_in_threadpool(queries.hosts_seen, utcnow() - dt.timedelta(days=7))
    except Exception:
        pass
    qs = "&".join(f"{k}={quote(val)}" for k, val in filters.items())
    if rng and not since_dt:
        qs += f"&range={rng}"
    fmt = "%Y-%m-%dT%H:%M"
    from_v = since_dt.strftime(fmt) if since_dt else ""
    to_v = until_dt.strftime(fmt) if until_dt else ""
    if from_v:
        qs += f"&from={quote(from_v)}"
    if to_v:
        qs += f"&to={quote(to_v)}"
    pages = max(1, -(-total // PAGE_SIZE))
    page_qs = qs + (f"&upto={upto_id}" if upto_id else "")
    return core.render(request, "traffic.html", rows=rows, filters=filters, error=err, hosts=hosts, qs=qs,
                       range=rng, ranges=list(queries.RANGES), from_v=from_v, to_v=to_v,
                       page=page, pages=pages, total=total, page_qs=page_qs, page_size=PAGE_SIZE,
                       page_links=_page_links(page, pages))


@router.get("/traffic/streams")
async def traffic_streams(request: Request):
    core.require(request)
    filters = _filters(request)
    before = request.query_params.get("before")
    before_id = int(before) if before and before.isdigit() else None
    try:
        rows = await run_in_threadpool(queries.browse_streams, filters, before_id, 100)
        err = None
    except Exception as exc:
        rows, err = [], str(exc)
    return core.render(request, "traffic_streams.html", rows=rows, filters=filters, error=err,
                       next_before=rows[-1]["id"] if len(rows) == 100 else None)


@router.get("/traffic/ip/{ip}")
async def ip_detail(request: Request, ip: str):
    core.require(request)
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return core.render(request, "error.html", status_code=404, title="Invalid IP", message="")
    profile = await run_in_threadpool(queries.ip_profile, ip)
    recent = await run_in_threadpool(queries.browse, {"ip": ip}, None, 50, None)
    s = request.state.db
    now = utcnow()
    bans = [b for b in s.execute(select(Ban).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))).scalars()
            if v.ip_in_cidrs(ip, [b.cidr])]
    return core.render(request, "ip.html", ip=ip, p=profile, recent=recent, bans=bans,
                       private=ipaddress.ip_address(ip).is_private)


@router.get("/analytics")
async def analytics_page(request: Request):
    core.require(request)
    try:
        hosts = await run_in_threadpool(queries.hosts_seen, utcnow() - dt.timedelta(days=30))
    except Exception:
        hosts = []
    return core.render(request, "analytics.html", hosts=hosts, ranges=list(queries.RANGES),
                       range=request.query_params.get("range") or "24h",
                       host=request.query_params.get("host") or "")


@router.get("/api/analytics")
async def api_analytics(request: Request):
    core.require(request)
    host: Optional[str] = (request.query_params.get("host") or "").strip().lower() or None
    if host:
        try:
            host = v.domain(host)
        except v.ValidationError:
            host = None
    data = await run_in_threadpool(queries.analytics, request.query_params.get("range"), host)

    def clean(obj):
        if isinstance(obj, dict):
            return {k: clean(x) for k, x in obj.items()}
        if isinstance(obj, list):
            return [clean(x) for x in obj]
        if isinstance(obj, float):
            return round(obj, 4)
        if hasattr(obj, "is_finite") or obj.__class__.__name__ == "Decimal":
            return float(obj)
        return core.json_safe(obj)

    return JSONResponse(clean(data))
