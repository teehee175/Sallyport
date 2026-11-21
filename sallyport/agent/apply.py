"""Render, validate, swap in, reload and verify nginx config, rolling back on failure.

sync_bans() rewrites only the live ban lists, so automatic bans never push unreviewed pending changes.
"""
from __future__ import annotations

import datetime as dt
import difflib
import hashlib
import logging
import os
import shutil
import threading
from pathlib import Path
from typing import Callable, Dict, List, Tuple

from sqlalchemy import or_, select
from sqlalchemy.orm import selectinload

from .. import db, geo, paths
from .. import settings as settings_mod
from ..db.models import (
    Ban,
    Certificate,
    ConfigRevision,
    GeoPolicy,
    Host,
    Stream,
    Upstream,
    utcnow,
)
from ..nginx.render import M, RenderInput, RenderResult, Renderer, normalize_bans
from . import certs, legacy, system

log = logging.getLogger("sallyport.agent.apply")

LOCK = threading.RLock()
STAGING = paths.NGINX_DIR / ".sp-staging"
LIVE = paths.NGINX_DIR / M
MARKER = "Managed by Sallyport"
# Large generated files are not stored in revisions (checksums only).
BULKY = (f"{M}/geo/cc4.map", f"{M}/geo/cc6.map")
BAN_FILES = (f"{M}/http/20-bans.conf", f"{M}/snippets/stream-bans.inc")
KEEP_BACKUPS = 20


class ApplyError(Exception):
    pass


def _proxy_secret() -> str:
    try:
        return paths.PROXY_SECRET_FILE.read_text().strip()
    except FileNotFoundError:
        raise ApplyError(f"{paths.PROXY_SECRET_FILE} is missing (re-run the installer)") from None


def active_bans(s) -> List[str]:
    now = utcnow()
    rows = s.execute(select(Ban.cidr).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))).scalars()
    return list(rows)


def load_input(s) -> Tuple[RenderInput, Dict[int, Certificate]]:
    st = settings_mod.get_all(s)
    hosts = list(s.execute(
        select(Host).options(selectinload(Host.locations))
    ).scalars())
    upstreams = {u.id: u for u in s.execute(select(Upstream).options(selectinload(Upstream.servers))).scalars()}
    streams = list(s.execute(select(Stream)).scalars())
    cert_rows = {c.id: c for c in s.execute(select(Certificate)).scalars()}
    policies = {p.id: p for p in s.execute(select(GeoPolicy)).scalars()}
    bans = active_bans(s)
    s.expunge_all()
    inp = RenderInput(
        settings=st,
        hosts=hosts,
        streams=streams,
        upstreams=upstreams,
        certificates=cert_rows,
        geo_policies=policies,
        bans=bans,
        proxy_secret=_proxy_secret(),
        web_port=int(os.environ.get("SALLYPORT_WEB_PORT", "8099")),
        generation=int(st.get("config.generation") or 1),
        geo_v4=geo.country_v4_ranges if geo.available() else None,
        geo_v6=geo.country_v6_cidrs if geo.available() and geo.has_v6() else None,
    )
    return inp, cert_rows


def ensure_dirs() -> None:
    for d, mode in (
        (paths.STATE_DIR, 0o755),
        (paths.BACKUP_DIR, 0o700),
        (paths.ACME_WEBROOT, 0o755),
        (paths.ACME_WEBROOT / ".well-known" / "acme-challenge", 0o755),
        (paths.SSL_DIR, 0o750),
    ):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, mode)
    paths.NGINX_LOG_DIR.mkdir(parents=True, exist_ok=True)


def render_current(s=None) -> Tuple[RenderResult, int, bool]:
    """Returns (result, generation, previously_applied_mux)."""
    own = s is None
    s = s or db.session()
    try:
        inp, cert_rows = load_input(s)
        prev_mux = bool(settings_mod.get(s, "config.applied_mux"))
    finally:
        if own:
            s.close()
    ensure_dirs()
    certs.ensure_base_certs(str(inp.settings.get("admin.listen_ip") or inp.settings.get("general.server_ip") or ""))
    ready = certs.sync_links(cert_rows.values())
    inp.cert_ready = lambda c: ready.get(c.id, False)
    res = Renderer(inp).render()
    return res, inp.generation, prev_mux


def live_files() -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        out["nginx.conf"] = paths.NGINX_DIR.joinpath("nginx.conf").read_text()
    except FileNotFoundError:
        pass
    if LIVE.is_dir():
        for p in sorted(LIVE.rglob("*")):
            if p.is_file():
                out[str(p.relative_to(paths.NGINX_DIR))] = p.read_text(errors="replace")
    return out


def _write_tree(files: Dict[str, str], root: Path) -> None:
    if root.exists():
        shutil.rmtree(root)
    old_umask = os.umask(0o077)
    try:
        root.mkdir(parents=True)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
    finally:
        os.umask(old_umask)
    # nginx.conf holds no secrets; keep it world-readable like a stock install.
    if (root / "nginx.conf").exists():
        os.chmod(root / "nginx.conf", 0o644)


def _backup(label: str) -> Path:
    paths.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    conf = paths.NGINX_DIR / "nginx.conf"
    original = paths.BACKUP_DIR / "original"
    if not original.exists() and conf.exists() and MARKER not in conf.read_text(errors="replace"):
        # First adoption: keep the hand-written nginx.conf forever.
        original.mkdir(mode=0o700)
        shutil.copy2(conf, original / "nginx.conf")
        (original / "README").write_text(
            "nginx.conf as it was before Sallyport took over. Restore with: sallyport-ctl restore-original\n"
        )
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    dest = paths.BACKUP_DIR / f"{stamp}-{label}"
    dest.mkdir(mode=0o700)
    if conf.exists():
        shutil.copy2(conf, dest / "nginx.conf")
    if LIVE.exists():
        shutil.copytree(LIVE, dest / M, symlinks=True)
    backups = sorted(p for p in paths.BACKUP_DIR.iterdir() if p.is_dir() and p.name != "original")
    for old in backups[:-KEEP_BACKUPS]:
        shutil.rmtree(old, ignore_errors=True)
    return dest


def _restore(backup: Path) -> None:
    conf = paths.NGINX_DIR / "nginx.conf"
    if (backup / "nginx.conf").exists():
        tmp = paths.NGINX_DIR / ".nginx.conf.sp-restore"
        shutil.copy2(backup / "nginx.conf", tmp)
        os.replace(tmp, conf)
    if LIVE.exists():
        shutil.rmtree(LIVE)
    if (backup / M).exists():
        shutil.copytree(backup / M, LIVE, symlinks=True)
    system.restorecon(conf, LIVE)


def _swap_in(staging: Path) -> None:
    old = paths.NGINX_DIR / f".{M}.old"
    if old.exists():
        shutil.rmtree(old)
    if LIVE.exists():
        os.replace(LIVE, old)
    os.replace(staging / M, LIVE)
    os.chmod(LIVE, 0o700)
    tmp = paths.NGINX_DIR / ".nginx.conf.sp-new"
    shutil.copy2(staging / "nginx.conf", tmp)
    os.replace(tmp, paths.NGINX_DIR / "nginx.conf")
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(staging, ignore_errors=True)
    system.restorecon(paths.NGINX_DIR / "nginx.conf", LIVE)


def _checksum(files: Dict[str, str]) -> str:
    h = hashlib.sha256()
    for k in sorted(files):
        h.update(k.encode() + b"\0" + files[k].encode() + b"\0")
    return h.hexdigest()


def _slim(files: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for k, v in files.items():
        if k in BULKY:
            out[k] = f"# {v.count(chr(10))} lines, sha256 {hashlib.sha256(v.encode()).hexdigest()}\n"
        else:
            out[k] = v
    return out


def _record(status: str, user: str, generation: int, summary: str, files: Dict[str, str],
            output: str) -> int:
    with db.scope() as s:
        rev = ConfigRevision(
            status=status, created_by=user, generation=generation, summary=summary[:4000],
            checksum=_checksum(files) if files else None, files=_slim(files) if files else {},
            test_output=output[-20000:],
        )
        s.add(rev)
        s.flush()
        return rev.id


def preflight(res: RenderResult, s_mux: bool, admin_port: int) -> Tuple[List[str], List[str]]:
    """Return (changes, errors) for SELinux, port conflicts and legacy collisions."""
    changes: List[str] = []
    errors: List[str] = []
    changes += system.ensure_booleans(["httpd_can_network_connect", "httpd_setrlimit"])
    c, e = system.ensure_http_ports(res.bind_ports)
    changes += c
    errors += e
    errors += system.port_conflicts(res.bind_ports)
    stream_ports = {(p, proto) for p, proto in res.bind_ports if p not in (80, 443, admin_port)}
    errors += legacy.listen_conflicts(legacy.scan(), s_mux, stream_ports, admin_port)
    return changes, errors


def preview() -> dict:
    with LOCK:
        res, generation, _ = render_current()
        current = live_files()
        diff_lines: List[str] = []
        changed = []
        for name in sorted(set(current) | set(res.files)):
            old, new = current.get(name), res.files.get(name)
            if old == new:
                continue
            changed.append(name)
            if name in BULKY:
                diff_lines.append(f"--- {name}: {(old or '').count(chr(10))} -> {(new or '').count(chr(10))} lines\n")
                continue
            diff_lines += difflib.unified_diff(
                (old or "").splitlines(keepends=True), (new or "").splitlines(keepends=True),
                fromfile=f"live/{name}" if old is not None else "/dev/null",
                tofile=f"new/{name}" if new is not None else "/dev/null",
            )
        _write_tree(res.files, STAGING)
        t = system.nginx_test(STAGING / "nginx.conf")
        shutil.rmtree(STAGING, ignore_errors=True)
        return {
            "generation": generation,
            "changed": changed,
            "diff": "".join(diff_lines)[:400000],
            "warnings": res.warnings,
            "test_ok": t.ok,
            "test_output": t.out,
        }


def apply(user: str = "system", summary: str = "", log_fn: Callable[[str], None] = log.info) -> dict:
    with LOCK:
        out: List[str] = []

        def say(msg: str) -> None:
            out.append(msg)
            log_fn(msg)

        with db.scope() as s:
            res, generation, prev_mux = render_current(s)
            st = settings_mod.get_all(s)
        mux = res.mux
        admin_port = int(st.get("admin.port") or 8443)
        for w in res.warnings:
            say(f"warning: {w}")
        changes, errors = preflight(res, mux, admin_port)
        for c in changes:
            say(c)
        if errors:
            for e in errors:
                say(f"error: {e}")
            rid = _record("failed", user, generation, summary or "preflight failed", res.files, "\n".join(out))
            return {"ok": False, "revision": rid, "output": "\n".join(out), "warnings": res.warnings}

        _write_tree(res.files, STAGING)
        t = system.nginx_test(STAGING / "nginx.conf")
        if not t.ok:
            say("nginx -t (staging) failed:")
            say(t.out)
            shutil.rmtree(STAGING, ignore_errors=True)
            rid = _record("failed", user, generation, summary or "validation failed", res.files, "\n".join(out))
            return {"ok": False, "revision": rid, "output": "\n".join(out), "warnings": res.warnings}
        say("nginx -t (staging): ok")

        backup = _backup(f"gen{generation}")
        _swap_in(STAGING)
        t = system.nginx_test()
        if not t.ok:
            say(f"nginx -t (live) failed, restoring previous config:\n{t.out}")
            _restore(backup)
            rid = _record("failed", user, generation, summary or "live validation failed", res.files, "\n".join(out))
            return {"ok": False, "revision": rid, "output": "\n".join(out), "warnings": res.warnings}

        restart = mux != prev_mux
        r = system.nginx_reload(restart=restart)
        say(r.out)
        if not r.ok:
            say("restoring previous configuration")
            _restore(backup)
            r2 = system.nginx_reload(restart=restart)
            say(r2.out)
            rid = _record("rolled_back", user, generation, summary or "reload failed", res.files, "\n".join(out))
            return {"ok": False, "revision": rid, "output": "\n".join(out), "warnings": res.warnings}

        if st.get("firewall.manage", True):
            zone = system.firewall_zone(st.get("firewall.zone") or "")
            try:
                from .. import validate as v

                admin_cidrs = v.cidrs(st.get("admin.allowed_cidrs") or [])
            except Exception:
                admin_cidrs = []
            rich = system.admin_rich_rules(admin_cidrs, admin_port)
            rich += system.admin_rich_rules(res.tunnel_peers, paths.TUNNEL_PORT)
            fw_changes, fw_errors = system.sync_firewall(zone, res.firewall_ports, rich)
            for c in fw_changes:
                say(c)
            for e in fw_errors:
                say(f"warning: {e}")

        rid = _record("applied", user, generation, summary or "applied", res.files, "\n".join(out))
        with db.scope() as s:
            settings_mod.put(s, "config.applied_generation", generation)
            settings_mod.put(s, "config.applied_mux", mux)
        say(f"applied generation {generation} (revision {rid})")
        return {"ok": True, "revision": rid, "output": "\n".join(out), "warnings": res.warnings}


def sync_bans(user: str = "system") -> dict:
    """Rewrite only the ban files of the live config and reload."""
    with LOCK:
        if not LIVE.exists():
            return {"ok": False, "output": "configuration has not been applied yet"}
        with db.scope() as s:
            inp, _ = load_input(s)
        env = Renderer(inp).env
        bans = normalize_bans(inp.bans)
        new = {
            f"{M}/http/20-bans.conf": env.get_template("http_bans.conf.j2").render(bans=bans),
            f"{M}/snippets/stream-bans.inc": env.get_template("stream_bans.inc.j2").render(bans=bans),
        }
        old = {}
        for rel, content in new.items():
            p = paths.NGINX_DIR / rel
            old[rel] = p.read_text() if p.exists() else None
        if all(old[k] == new[k] for k in new):
            return {"ok": True, "output": "bans unchanged", "count": len(bans)}
        for rel, content in new.items():
            p = paths.NGINX_DIR / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + ".sp-tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(content)
            os.replace(tmp, p)

        def revert() -> None:
            for rel, content in old.items():
                p = paths.NGINX_DIR / rel
                if content is None:
                    p.unlink(missing_ok=True)
                else:
                    p.write_text(content)

        t = system.nginx_test()
        if not t.ok:
            revert()
            return {"ok": False, "output": f"nginx -t failed, bans reverted:\n{t.out}"}
        rr = system.nginx_reload()
        if not rr.ok:
            revert()
            system.nginx_reload()
            return {"ok": False, "output": f"reload failed, bans reverted:\n{rr.out}"}
        return {"ok": True, "output": f"{len(bans)} active bans loaded", "count": len(bans)}


def refresh_geo_tables() -> dict:
    """After a geo database update, regenerate the live geo tables for the same countries."""
    with LOCK:
        if not LIVE.exists() or not geo.available():
            return {"ok": False, "output": "nothing to refresh"}
        import re

        files = {}
        for rel, getter in ((f"{M}/geo/cc4.map", geo.country_v4_ranges), (f"{M}/geo/cc6.map", geo.country_v6_cidrs)):
            p = paths.NGINX_DIR / rel
            if not p.exists():
                continue
            text = p.read_text()
            ccs = sorted({m for m in re.findall(r" ([A-Z]{2});$", text, re.M)})
            keep = [ln for ln in text.splitlines() if ln.endswith(" LAN;")]
            lines = [f"{r} {cc};" for cc in ccs for r in getter(cc)] + keep
            files[p] = (text, "\n".join(lines) + "\n")
        for p, (_, new) in files.items():
            p.write_text(new)
        t = system.nginx_test()
        if not t.ok:
            for p, (old, _) in files.items():
                p.write_text(old)
            return {"ok": False, "output": t.out}
        r = system.nginx_reload()
        return {"ok": r.ok, "output": r.out}


def rollback(revision_id: int, user: str) -> dict:
    """Re-install the files of a previous applied revision (emergency revert).

    The database still holds the newer desired state; the next Apply re-renders it.
    """
    with LOCK:
        with db.scope() as s:
            rev = s.get(ConfigRevision, revision_id)
            if rev is None or rev.status != "applied":
                raise ApplyError("only applied revisions can be restored")
            files = dict(rev.files or {})
            generation = rev.generation
        current = live_files()
        for bulky in BULKY:
            if bulky in current:
                files[bulky] = current[bulky]
        # Ban lists always reflect the present.
        for rel in BAN_FILES:
            if rel in current:
                files[rel] = current[rel]
        _write_tree(files, STAGING)
        t = system.nginx_test(STAGING / "nginx.conf")
        if not t.ok:
            shutil.rmtree(STAGING, ignore_errors=True)
            return {"ok": False, "output": t.out}
        backup = _backup(f"pre-rollback-{revision_id}")
        _swap_in(STAGING)
        r = system.nginx_reload(restart=True)
        if not r.ok:
            _restore(backup)
            system.nginx_reload(restart=True)
            return {"ok": False, "output": r.out}
        rid = _record("applied", user, generation, f"rollback to revision {revision_id}", files, r.out)
        with db.scope() as s:
            settings_mod.put(s, "config.applied_generation", -1)  # force "pending" banner
        return {"ok": True, "revision": rid, "output": r.out}


def restore_original() -> dict:
    """Put the pre-Sallyport nginx.conf back and remove the managed tree (uninstall)."""
    with LOCK:
        original = paths.BACKUP_DIR / "original" / "nginx.conf"
        if not original.exists():
            raise ApplyError("no original nginx.conf backup found")
        _backup("pre-restore-original")
        shutil.copy2(original, paths.NGINX_DIR / "nginx.conf")
        if LIVE.exists():
            shutil.rmtree(LIVE)
        system.restorecon(paths.NGINX_DIR / "nginx.conf")
        t = system.nginx_test()
        if not t.ok:
            return {"ok": False, "output": t.out}
        r = system.nginx_reload(restart=True)
        return {"ok": r.ok, "output": r.out}
