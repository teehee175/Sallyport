from __future__ import annotations

import datetime as dt
import ipaddress
from typing import Optional

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import or_, select

from ... import validate as v
from ...db.models import Ban, utcnow
from .. import core, queries

router = APIRouter()

FILTER_KEYS = ("host", "ip", "country", "status", "status_class", "method", "path", "device", "blocked", "rule", "route",
               "bot", "blocked_any", "admin")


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


@router.get("/traffic")
async def traffic(request: Request):
    core.require(request)
    filters = _filters(request)
    before = request.query_params.get("before")
    before_id = int(before) if before and before.isdigit() else None
    rng = request.query_params.get("range") or ""
    since = None
    if rng in queries.RANGES:
        since = utcnow() - queries.RANGES[rng][0]
    try:
        rows = await run_in_threadpool(queries.browse, filters, before_id, 100, since)
        err = None
    except Exception as exc:
        rows, err = [], str(exc)
    hosts = []
    try:
        hosts = await run_in_threadpool(queries.hosts_seen, utcnow() - dt.timedelta(days=7))
    except Exception:
        pass
    qs = "&".join(f"{k}={val}" for k, val in filters.items())
    if rng:
        qs += f"&range={rng}"
    return core.render(request, "traffic.html", rows=rows, filters=filters, error=err, hosts=hosts, qs=qs,
                       range=rng, ranges=list(queries.RANGES), next_before=rows[-1]["id"] if len(rows) == 100 else None)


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
