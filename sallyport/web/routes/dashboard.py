from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import func, or_, select, text

from ... import __version__
from ... import settings as settings_mod
from ... import update as update_mod
from ...agent import client as agent
from ...db.models import Ban, Certificate, Host, Job, Stream, utcnow
from .. import core, queries

router = APIRouter()


@router.get("/")
def dashboard(request: Request):
    core.require(request)
    s = request.state.db
    now = utcnow()
    try:
        data = queries.dashboard()
        log_error = None
    except Exception as exc:
        data, log_error = {}, str(exc)
    soon = now + dt.timedelta(days=21)
    certs = list(s.execute(
        select(Certificate).where(or_(Certificate.status.in_(("error", "expired", "pending")),
                                      Certificate.not_after < soon))
    ).scalars())
    counts = {
        "hosts": s.scalar(select(func.count(Host.id))),
        "hosts_enabled": s.scalar(select(func.count(Host.id)).where(Host.enabled.is_(True))),
        "streams": s.scalar(select(func.count(Stream.id))),
        "bans": s.scalar(select(func.count(Ban.id)).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))),
        "jobs_failed": s.scalar(select(func.count(Job.id)).where(
            Job.status == "failed", Job.created_at > now - dt.timedelta(days=2))),
    }
    chart = {"series": [{k: core.json_safe(val) for k, val in r.items()} for r in data.get("series", [])]}
    return core.render(request, "dashboard.html", data=data, log_error=log_error, certs=certs, counts=counts,
                       chart=chart)


@router.get("/api/status")
async def api_status(request: Request):
    ctx = core.require(request)
    try:
        st = await run_in_threadpool(agent.call, "status", None, ctx.user.username, 30)
        return JSONResponse({"ok": True, "status": st})
    except agent.AgentError as exc:
        return JSONResponse({"ok": False, "error": str(exc)})


@router.get("/api/jobs/{job_id}")
def api_job(request: Request, job_id: int):
    core.require(request)
    job = request.state.db.get(Job, job_id)
    if job is None:
        return JSONResponse({"ok": False}, status_code=404)
    return JSONResponse({
        "ok": True, "status": job.status, "output": job.output or "", "kind": job.kind,
        "finished": job.status in ("success", "failed"),
    })


@router.get("/jobs/{job_id}")
def job_page(request: Request, job_id: int):
    core.require(request)
    job = request.state.db.get(Job, job_id)
    if job is None:
        return core.render(request, "error.html", status_code=404, title="Job not found", message="")
    back = request.query_params.get("back") or "/"
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    return core.render(request, "job.html", job=job, back=back)


@router.get("/healthz")
def healthz(request: Request):
    request.state.db.execute(text("SELECT 1"))
    return JSONResponse({"ok": True, "version": __version__})


@router.get("/system")
async def system_page(request: Request):
    ctx = core.require(request, "operator")
    try:
        st = await run_in_threadpool(agent.call, "status", None, ctx.user.username, 60)
        upd = await run_in_threadpool(agent.call, "update.status", None, ctx.user.username, 30)
        err = None
    except agent.AgentError as exc:
        st, upd, err = None, None, str(exc)
    return core.render(request, "system.html", status=st, error=err, upd=upd,
                       settings=core.cached_settings(force=True),
                       is_newer=lambda tag: bool(tag) and update_mod.newest([tag]) == tag)


@router.get("/api/update/status")
async def api_update_status(request: Request):
    ctx = core.require(request, "operator")
    try:
        res = await run_in_threadpool(agent.call, "update.status", None, ctx.user.username, 30)
    except agent.AgentError as exc:
        return JSONResponse({"ok": False, "error": str(exc), "running": True})
    run = res.get("run") or {}
    return JSONResponse({"ok": True, "running": res.get("running"), "state": run.get("state"),
                         "log": run.get("log") or []})


@router.post("/system/update/check")
async def update_check(request: Request):
    ctx = core.require(request, "operator")
    await core.form(request)
    try:
        res = await run_in_threadpool(agent.call, "update.check", None, ctx.user.username, 300)
    except agent.AgentError as exc:
        core.flash(request, f"Check failed: {exc}", "error")
        return core.redirect("/system#updates")
    core.invalidate_settings()
    if res.get("error"):
        core.flash(request, f"Check failed: {res['error']}", "error")
    elif res.get("available"):
        core.flash(request, f"{res['latest']} is available.", "success")
    else:
        core.flash(request, f"Sallyport {res['current']} is the latest release.", "success")
    return core.redirect("/system#updates")


@router.post("/system/update/apply")
async def update_apply(request: Request):
    ctx = core.require(request, "admin")
    f = await core.form(request)
    tag = f.str("tag")
    try:
        await run_in_threadpool(agent.call, "update.apply", {"tag": tag}, ctx.user.username, 60)
    except agent.AgentError as exc:
        core.flash(request, f"Update not started: {exc}", "error")
        return core.redirect("/system#updates")
    core.audit(request, "update.apply", tag)
    core.flash(request, f"Updating to {tag}. The panel restarts partway through; this page follows along.", "info")
    return core.redirect("/system#updates")


@router.post("/system/update/settings")
async def update_settings(request: Request):
    core.require(request, "admin")
    f = await core.form(request)
    s = request.state.db
    window = f.str("window") or "03:00-05:00"
    if not update_mod.WINDOW_RE.match(window):
        core.flash(request, "The window must look like 03:00-05:00 (server time).", "error")
        return core.redirect("/system#updates")
    values = {"update.check": f.bool("check"), "update.auto": f.bool("auto"), "update.window": window,
              "update.notify": f.bool("notify")}
    for key, val in values.items():
        settings_mod.put(s, key, val)
    core.audit(request, "update.settings", "", values)
    s.commit()
    core.invalidate_settings()
    core.flash(request, "Update settings saved.", "success")
    return core.redirect("/system#updates")
