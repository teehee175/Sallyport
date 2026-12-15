"""JSON-over-unix-socket RPC server; the only Sallyport process that runs as root.

Callers are identified by SO_PEERCRED uid; no command runs programs or writes caller-supplied files.
"""
from __future__ import annotations

import grp
import datetime as dt
import json
import logging
import os
import pwd
import signal
import socket
import socketserver
import struct
import threading
import time
from typing import Any, Callable, Dict, Optional, Set

from sqlalchemy import select

from .. import __version__, db, geo, notify, paths
from .. import settings as settings_mod
from .. import update as update_mod
from ..db.models import Ban
from . import apply as apply_mod
from . import certs, cfbans, legacy, system, tunnel
from .jobs import JobRunner

log = logging.getLogger("sallyport.agent")

WEB_USER = os.environ.get("SALLYPORT_WEB_USER", "sallyport")
COLLECTOR_USER = os.environ.get("SALLYPORT_COLLECTOR_USER", "sallyport-col")
RPC_GROUP = os.environ.get("SALLYPORT_RPC_GROUP", "sallyport-rpc")
MAX_REQUEST = 4 * 1024 * 1024


class Caller:
    def __init__(self, uid: int):
        self.uid = uid
        self.role = "unknown"
        if uid == 0:
            self.role = "root"
        else:
            for name, role in ((WEB_USER, "web"), (COLLECTOR_USER, "collector")):
                try:
                    if pwd.getpwnam(name).pw_uid == uid:
                        self.role = role
                except KeyError:
                    pass


Command = Callable[[dict, str], Any]
REGISTRY: Dict[str, tuple] = {}


def command(name: str, roles: Set[str]):
    def deco(fn: Command) -> Command:
        REGISTRY[name] = (fn, roles | {"root"})
        return fn

    return deco


jobs: Optional[JobRunner] = None
_ban_sync_lock = threading.Lock()
_last_ban_sync = [0.0]


def _int(args: dict, key: str) -> int:
    try:
        return int(args[key])
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"'{key}' must be an integer") from None


@command("ping", {"web", "collector"})
def _ping(args: dict, user: str) -> dict:
    return {"pong": True, "version": __version__}


@command("status", {"web"})
def _status(args: dict, user: str) -> dict:
    ls = system.listeners()
    return {
        "version": __version__,
        "nginx": {"active": system.nginx_active(), "version": system.nginx_version()},
        "selinux": system.selinux_mode(),
        "firewalld": system.firewalld_running(),
        "listeners": [l.__dict__ for l in ls if "nginx" in l.procs],
        "conflicting_services": system.service_states(),
        "geo": {"available": geo.available(), "meta": geo.meta(), "ipv6": geo.has_v6()},
        "managed": (paths.NGINX_DIR / paths.MANAGED_NAME).exists(),
        "denials": system.recent_denials(),
    }


@command("preview", {"web"})
def _preview(args: dict, user: str) -> dict:
    return apply_mod.preview()


@command("apply", {"web"})
def _apply(args: dict, user: str) -> dict:
    res = apply_mod.apply(user=user, summary=str(args.get("summary") or "")[:500])
    if res.get("ok"):
        with db.scope() as s:
            automatic = settings_mod.get(s, "tunnel.mode") == "api"
        if automatic and jobs is not None:
            # Routes and DNS follow the hosts: push them once nginx serves the new config.
            res["tunnel_job"] = jobs.submit("tunnel.sync", tunnel.sync, user)
    return res


@command("rollback", {"web"})
def _rollback(args: dict, user: str) -> dict:
    return apply_mod.rollback(_int(args, "revision_id"), user)


@command("bans.sync", {"web", "collector"})
def _bans_sync(args: dict, user: str) -> dict:
    # Debounce: the collector may request this in bursts.
    with _ban_sync_lock:
        wait = 5.0 - (time.time() - _last_ban_sync[0])
        if wait > 0:
            time.sleep(wait)
        res = apply_mod.sync_bans(user)
        _last_ban_sync[0] = time.time()
        cfbans.kick()
        return res


@command("cert.issue", {"web"})
def _cert_issue(args: dict, user: str) -> dict:
    cid = _int(args, "cert_id")
    assert jobs is not None
    job = jobs.submit("cert.issue", lambda say: certs.issue(cid, say), user, ref_id=cid)
    return {"job_id": job}


@command("cert.inspect", {"web"})
def _cert_inspect(args: dict, user: str) -> dict:
    return certs.inspect_files(str(args.get("cert_path") or ""), str(args.get("key_path") or ""))


@command("cert.scan_letsencrypt", {"web"})
def _cert_scan(args: dict, user: str) -> list:
    return certs.scan_letsencrypt()


@command("dns.test", {"web"})
def _dns_test(args: dict, user: str) -> dict:
    return certs.test_provider(_int(args, "provider_id"))


@command("geo.update", {"web"})
def _geo_update(args: dict, user: str) -> dict:
    assert jobs is not None
    return {"job_id": jobs.submit("geo.update", _geo_job, user)}


def _geo_job(say) -> bool:
    with db.scope() as s:
        st = settings_mod.get_all(s)
    geo.update(city=bool(st.get("geo.city", True)), ipv6=bool(st.get("geo.ipv6", False)), log_fn=say)
    say(json.dumps(apply_mod.refresh_geo_tables()))
    return geo.available()


@command("tunnel.status", {"web"})
def _tunnel_status(args: dict, user: str) -> dict:
    return tunnel.status()


@command("tunnel.configure", {"web"})
def _tunnel_configure(args: dict, user: str) -> dict:
    assert jobs is not None
    return {"job_id": jobs.submit("tunnel.configure", tunnel.configure, user)}


@command("tunnel.sync", {"web"})
def _tunnel_sync(args: dict, user: str) -> dict:
    assert jobs is not None
    return {"job_id": jobs.submit("tunnel.sync", tunnel.sync, user)}


@command("tunnel.check_token", {"web"})
def _tunnel_check_token(args: dict, user: str) -> dict:
    return {"tunnel_id": tunnel.token_tunnel_id(str(args.get("token") or ""))}


@command("legacy.scan", {"web"})
def _legacy_scan(args: dict, user: str) -> list:
    return legacy.scan()


@command("legacy.read", {"web"})
def _legacy_read(args: dict, user: str) -> Optional[str]:
    return legacy.read_text(str(args.get("name") or ""), str(args.get("context") or ""))


@command("legacy.toggle", {"web"})
def _legacy_toggle(args: dict, user: str) -> str:
    with apply_mod.LOCK:
        return legacy.toggle(str(args.get("name") or ""), str(args.get("context") or ""), bool(args.get("enable")))


@command("update.status", {"web"})
def _update_status(args: dict, user: str) -> dict:
    return update_mod.summary()


@command("update.check", {"web"})
def _update_check(args: dict, user: str) -> dict:
    return _check_for_update()


@command("update.apply", {"web"})
def _update_apply(args: dict, user: str) -> dict:
    return update_mod.launch(str(args.get("tag") or ""), user)


def _check_for_update() -> dict:
    res = update_mod.check()
    with db.scope() as s:
        settings_mod.put(s, "update.last_check", res)
        st = settings_mod.get_all(s)
        announce = res["available"] and st.get("update.notified") != res["latest"]
        if announce:
            settings_mod.put(s, "update.notified", res["latest"])
    if announce and st.get("update.notify", True) and st.get("feeds.notify_url"):
        notify.send(st["feeds.notify_url"], f"Sallyport {res['latest']} is available",
                    [f"Installed: {__version__}.", (res.get("notes") or "").split("\n\n")[0][:500]])
    return res


def _auto_update() -> None:
    with db.scope() as s:
        st = settings_mod.get_all(s)
    last = st.get("update.last_check") or {}
    tag = last.get("latest")
    if not (st.get("update.auto") and last.get("available") and tag):
        return
    if update_mod.newest([tag]) != tag or update_mod.read_status().get("failed_version") == tag:
        return
    if update_mod.in_window(str(st.get("update.window") or ""), dt.datetime.now()) and not update_mod.running():
        log.info("starting automatic update to %s", tag)
        update_mod.launch(tag, "auto-update")


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        raw = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        caller = Caller(uid)
        resp: Dict[str, Any]
        try:
            line = self.rfile.readline(MAX_REQUEST)
            req = json.loads(line or b"{}")
            cmd = str(req.get("cmd") or "")
            args = req.get("args") or {}
            if not isinstance(args, dict):
                raise ValueError("args must be an object")
            entry = REGISTRY.get(cmd)
            if entry is None:
                raise PermissionError(f"unknown command {cmd!r}")
            fn, roles = entry
            if caller.role not in roles:
                log.warning("denied %s for uid %s (%s)", cmd, uid, caller.role)
                raise PermissionError(f"{caller.role} may not call {cmd}")
            user = str(req.get("user") or caller.role)[:64]
            log.info("%s: %s by %s", caller.role, cmd, user)
            resp = {"ok": True, "result": fn(args, user)}
        except (PermissionError, ValueError, certs.CertError, apply_mod.ApplyError, tunnel.TunnelError,
                update_mod.UpdateError) as exc:
            resp = {"ok": False, "error": str(exc)}
        except Exception as exc:
            log.exception("command failed")
            resp = {"ok": False, "error": f"internal error: {exc.__class__.__name__}: {exc}"}
        self.wfile.write(json.dumps(resp, default=str).encode() + b"\n")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def scheduler(stop: threading.Event) -> None:
    last: Dict[str, float] = {}
    ban_sig = [None]

    def due(name: str, every: float) -> bool:
        now = time.time()
        if now - last.get(name, 0) >= every:
            last[name] = now
            return True
        return False

    stop.wait(20)
    while not stop.is_set():
        try:
            if due("bans", 60):
                with db.scope() as s:
                    sig = tuple(sorted(apply_mod.active_bans(s)))
                    # Drop long-expired automatic bans so the table stays small.
                    for b in s.execute(select(Ban).where(Ban.source == "auto")).scalars():
                        if b.expires_at is not None and (b.expires_at.timestamp() + 7 * 86400) < time.time():
                            s.delete(b)
                if ban_sig[0] is not None and sig != ban_sig[0]:
                    log.info("ban list changed (expiry or external edit); syncing: %s",
                             apply_mod.sync_bans("scheduler"))
                ban_sig[0] = sig
            if due("certs", 6 * 3600):
                certs.refresh_existing()
                for cid in certs.due_for_renewal():
                    assert jobs is not None
                    jobs.submit("cert.renew", lambda say, c=cid: certs.issue(c, say), "scheduler", ref_id=cid)
            if due("geo", 24 * 3600) and geo.needs_update():
                assert jobs is not None
                jobs.submit("geo.update", _geo_job, "scheduler")
            if due("update-check", 12 * 3600):
                with db.scope() as s:
                    enabled = settings_mod.get(s, "update.check")
                if enabled:
                    _check_for_update()
            if due("update-auto", 300):
                _auto_update()
        except Exception:
            log.exception("scheduler tick failed")
        stop.wait(30)


def _socket_group() -> Optional[int]:
    try:
        return grp.getgrnam(RPC_GROUP).gr_gid
    except KeyError:
        log.warning("group %s missing; socket will be root-only", RPC_GROUP)
        return None


def main() -> None:
    logging.basicConfig(level=os.environ.get("SALLYPORT_LOG_LEVEL", "INFO"),
                        format="%(levelname)s %(name)s: %(message)s")
    if os.geteuid() != 0:
        raise SystemExit("sallyport-agent must run as root")
    global jobs
    paths.RUN_DIR.mkdir(parents=True, exist_ok=True)
    gid = _socket_group()
    os.chown(paths.RUN_DIR, 0, gid if gid is not None else 0)
    os.chmod(paths.RUN_DIR, 0o750)
    sock_path = str(paths.AGENT_SOCKET)
    try:
        os.unlink(sock_path)
    except FileNotFoundError:
        pass
    old_umask = os.umask(0o117)
    server = Server(sock_path, Handler)
    os.umask(old_umask)
    os.chown(sock_path, 0, gid if gid is not None else 0)
    os.chmod(sock_path, 0o660)

    apply_mod.ensure_dirs()
    jobs = JobRunner()
    stop = threading.Event()
    threading.Thread(target=scheduler, args=(stop,), name="sp-scheduler", daemon=True).start()
    threading.Thread(target=cfbans.worker, args=(stop,), name="sp-cfbans", daemon=True).start()

    def _term(signum, frame):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    log.info("Sallyport agent %s listening on %s", __version__, sock_path)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        try:
            os.unlink(sock_path)
        except FileNotFoundError:
            pass
        db.dispose_all()


if __name__ == "__main__":
    main()
