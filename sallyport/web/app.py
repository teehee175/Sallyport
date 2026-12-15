"""FastAPI application factory for the admin panel."""
from __future__ import annotations

import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from .. import db, paths, security
from .. import validate as v
from . import core

log = logging.getLogger("sallyport.web")

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; "
    "base-uri 'none'; object-src 'none'"
)


def _proxy_secret() -> str:
    try:
        return paths.PROXY_SECRET_FILE.read_text().strip()
    except (FileNotFoundError, PermissionError):
        return ""


class Gate(BaseHTTPMiddleware):
    """Reject anything that did not come through nginx, or from outside the admin allowlist."""

    def __init__(self, app, secret: str, trust_direct: bool):
        super().__init__(app)
        self.secret = secret
        self.trust_direct = trust_direct

    async def dispatch(self, request: Request, call_next):
        if not self.trust_direct:
            got = request.headers.get("x-sallyport-proxy-secret", "")
            if not self.secret or not got or not security.consteq(got, self.secret):
                return PlainTextResponse("Forbidden", status_code=403)
            ip = core.client_ip(request)
            allowed = core.cached_settings().get("admin.allowed_cidrs") or []
            # The updater's health check calls /healthz on loopback with the secret.
            if request.url.path != "/healthz" and not v.ip_in_cidrs(ip, allowed):
                log.warning("blocked admin request from %s (not in allowlist)", ip)
                return PlainTextResponse("Forbidden", status_code=403)
        request.state.db = db.session()
        try:
            request.state.ctx = core.load_session(request)
            response: Response = await call_next(request)
            request.state.db.commit()
        except Exception:
            request.state.db.rollback()
            raise
        finally:
            request.state.db.close()
        h = response.headers
        h.setdefault("Content-Security-Policy", CSP)
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if not request.url.path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-store")
        return response


def create_app() -> FastAPI:
    app = FastAPI(title="Sallyport", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    from .routes import (
        auth, certs, config, dashboard, hosts, security as security_routes, settings, streams, traffic,
        tunnel, upstreams, users,
    )

    for mod in (auth, dashboard, hosts, upstreams, streams, certs, security_routes, traffic, config, users,
                settings, tunnel):
        app.include_router(mod.router)

    @app.exception_handler(core.LoginRequired)
    async def _login(request: Request, exc: core.LoginRequired):
        if request.url.path.startswith("/api/"):
            return PlainTextResponse("login required", status_code=401)
        return core.redirect("/login")

    @app.exception_handler(core.Redirect)
    async def _redir(request: Request, exc: core.Redirect):
        return core.redirect(exc.url)

    @app.exception_handler(core.Forbidden)
    async def _forbidden(request: Request, exc: core.Forbidden):
        if request.url.path.startswith("/api/"):
            return PlainTextResponse("forbidden", status_code=403)
        return core.render(request, "error.html", status_code=403, title="Not allowed",
                           message="Your role does not allow this action, or the form expired. "
                                   "Reload the page and try again.")

    @app.exception_handler(404)
    async def _nf(request: Request, exc):
        if not hasattr(request.state, "ctx"):
            return PlainTextResponse("Not found", status_code=404)
        return core.render(request, "error.html", status_code=404, title="Not found",
                           message="That page or object does not exist.")

    app.state.trust_direct = os.environ.get("SALLYPORT_WEB_TRUST_DIRECT") == "1"
    app.add_middleware(Gate, secret=_proxy_secret(), trust_direct=app.state.trust_direct)
    return app
