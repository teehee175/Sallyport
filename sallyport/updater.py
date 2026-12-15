"""Install a signed release, as root, in the transient sallyport-update unit (started by update.launch).

Backs up first; if the installer or the health check fails, switches back to the previous environment,
unit files and (when the schema changed) database.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import List, Optional

from . import __version__, paths, update
from .env import load_env_file

UNIT_DIR = Path("/etc/systemd/system")
LOGROTATE = Path("/etc/logrotate.d/sallyport")
SERVICES = ("sallyport-agent", "sallyport-web", "sallyport-collector")
KEEP = 3
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Run:
    def __init__(self, tag: str, user: str):
        previous = update.read_status()
        self.status = {"state": "running", "from": __version__, "to": tag, "user": user, "started": update.now_iso(),
                       "finished": None, "error": None, "log": [],
                       "failed_version": previous.get("failed_version")}
        update.write_status(self.status)

    def say(self, msg: str) -> None:
        msg = ANSI.sub("", str(msg)).rstrip()
        print(msg, flush=True)
        self.status["log"] = (self.status["log"] + [msg])[-600:]
        update.write_status(self.status)

    def finish(self, state: str, error: Optional[str] = None) -> None:
        self.status.update(state=state, error=error, finished=update.now_iso())
        if state == "success":
            self.status["failed_version"] = None
        elif state in ("rolled_back", "rollback_failed"):
            self.status["failed_version"] = self.status["to"]
        update.write_status(self.status)


def sh(args: List[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def use_env_layout(say) -> None:
    """Older installs kept the environment as a plain directory; make it a symlink so it can be switched back."""
    venv = paths.VENV_DIR
    if venv.is_dir() and not venv.is_symlink():
        paths.ENVS_DIR.mkdir(parents=True, exist_ok=True)
        target = paths.ENVS_DIR / f"{__version__}-{dt.datetime.now():%Y%m%d%H%M%S}"
        os.rename(venv, target)
        os.symlink(target, venv)
        say(f"Moved the current environment to {target}")


def point_env(target: str) -> None:
    tmp = paths.VENV_DIR.with_name("venv.rollback")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    os.symlink(target, tmp)
    os.replace(tmp, paths.VENV_DIR)


def owner_env() -> None:
    for name in ("owner.env", "agent.env"):
        for k, v in load_env_file(paths.ETC_DIR / name).items():
            os.environ.setdefault(k, v)
    if os.environ.get("SALLYPORT_OWNER_DB_URL"):
        os.environ["SALLYPORT_DB_URL"] = os.environ["SALLYPORT_OWNER_DB_URL"]
        os.environ["SALLYPORT_LOG_DB_URL"] = os.environ.get("SALLYPORT_OWNER_LOG_DB_URL") or os.environ["SALLYPORT_OWNER_DB_URL"]


def schema_versions() -> dict:
    from sqlalchemy import text

    from . import db

    try:
        with db.scope() as s:
            return {r[0]: r[1] for r in s.execute(text("SELECT component, version FROM sp_schema"))}
    except Exception:
        return {}
    finally:
        db.dispose_all()


def local_db_name() -> Optional[str]:
    """The config database name when it lives on this host's unix socket (so pg_dump can run as postgres)."""
    url = os.environ.get("SALLYPORT_OWNER_DB_URL", "")
    m = re.match(r"^postgresql(?:\+\w+)?://[^@]*@/(\w+)\?host=/run/postgresql$", url)
    return m.group(1) if m else None


def dump_db(dest: Path, say) -> Optional[Path]:
    name = local_db_name()
    if not name:
        say("The database is remote, so no database backup was taken; schema changes can't be undone automatically.")
        return None
    out = dest / f"{name}.dump"
    with open(out, "wb") as fh:
        r = subprocess.run(["runuser", "-u", "postgres", "--", "pg_dump", "-Fc", name], stdout=fh,
                           stderr=subprocess.PIPE, timeout=1800)
    if r.returncode != 0:
        raise update.UpdateError("database backup failed: " + r.stderr.decode(errors="replace")[:300])
    say(f"Database backed up ({out.stat().st_size // 1024} KiB)")
    return out


def restore_db(dump: Path, say) -> None:
    name = dump.name[:-len(".dump")]
    with open(dump, "rb") as fh:
        r = subprocess.run(["runuser", "-u", "postgres", "--", "pg_restore", "--clean", "--if-exists", "-d", name],
                           stdin=fh, capture_output=True, timeout=3600)
    say("Database restored" if r.returncode == 0 else
        "pg_restore reported problems: " + r.stderr.decode(errors="replace").strip()[-500:])


def web_port() -> str:
    return load_env_file(paths.ETC_DIR / "web.env").get("SALLYPORT_WEB_PORT", "8099")


def health_once(expect: str) -> Optional[str]:
    for unit in SERVICES + ("nginx",):
        if sh(["systemctl", "is-active", "--quiet", unit]).returncode != 0:
            return f"{unit} is not running"
    from .agent import client

    try:
        got = client.call("ping", timeout=15).get("version")
    except Exception as exc:
        return f"agent: {exc}"
    if got != expect:
        return f"agent reports version {got}, expected {expect}"
    if sh(["nginx", "-t", "-q"]).returncode != 0:
        return "nginx -t fails"
    req = urllib.request.Request(f"http://127.0.0.1:{web_port()}/healthz",
                                 headers={"X-Sallyport-Proxy-Secret": paths.PROXY_SECRET_FILE.read_text().strip()})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status != 200:
                return f"panel answered {r.status}"
    except urllib.error.HTTPError as exc:
        return f"panel answered {exc.code}"
    except OSError as exc:
        return f"panel: {exc}"
    return None


def healthy(expect: str, timeout: int = 150) -> Optional[str]:
    deadline = time.time() + timeout
    problem = "not checked"
    while time.time() < deadline:
        problem = health_once(expect)
        if problem is None:
            return None
        time.sleep(3)
    return problem


def restart_services(say) -> None:
    sh(["systemctl", "daemon-reload"])
    sh(["systemctl", "restart", "sallyport-agent"])
    for _ in range(40):
        if paths.AGENT_SOCKET.exists():
            break
        time.sleep(0.5)
    sh(["systemctl", "restart", "sallyport-web", "sallyport-collector"])
    say("Services restarted")


def run_installer(src: Path, say) -> int:
    env = dict(os.environ, HOME="/root", LANG="C.UTF-8", TERM="dumb")
    proc = subprocess.Popen(["bash", str(src / "install.sh"), "--upgrade"], cwd=src, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    assert proc.stdout is not None
    for line in proc.stdout:
        if line.strip():
            say("  " + line.rstrip())
    return proc.wait(timeout=3600)


def prune(folder: Path) -> None:
    if not folder.is_dir():
        return
    entries = sorted((p for p in folder.iterdir()), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in entries[KEEP:]:
        shutil.rmtree(old, ignore_errors=True)


def notify(title: str, lines: List[str]) -> None:
    try:
        from . import db, notify as notify_mod
        from . import settings as settings_mod

        with db.scope() as s:
            st = settings_mod.get_all(s)
        db.dispose_all()
        if st.get("update.notify", True) and st.get("feeds.notify_url"):
            notify_mod.send(st["feeds.notify_url"], title, lines)
    except Exception:
        pass


def rollback(run: Run, prev_env: str, backup: Path, schema_before: dict, dump: Optional[Path]) -> None:
    say = run.say
    say(f"Rolling back to {__version__}")
    failed_env = os.path.realpath(paths.VENV_DIR)
    point_env(prev_env)
    # Drop the failed release's environment so it doesn't crowd good ones out of the installer's keep-3 pruning.
    if failed_env != prev_env and Path(failed_env).parent == paths.ENVS_DIR:
        shutil.rmtree(failed_env, ignore_errors=True)
    saved = backup / "units"
    for unit in UNIT_DIR.glob("sallyport-*"):
        if unit.suffix in (".service", ".timer") and not (saved / unit.name).exists():
            sh(["systemctl", "disable", "--now", unit.name])
            unit.unlink()
    for unit in saved.glob("*"):
        shutil.copy2(unit, UNIT_DIR / unit.name)
    if (backup / "logrotate").exists():
        shutil.copy2(backup / "logrotate", LOGROTATE)
    sh(["ln", "-sf", str(paths.VENV_DIR / "bin" / "sallyport-ctl"), "/usr/local/sbin/sallyport-ctl"])
    if schema_versions() != schema_before:
        if dump is not None:
            say("The schema changed during the update; restoring the database backup")
            sh(["systemctl", "stop", *SERVICES])
            restore_db(dump, say)
        else:
            say("The schema changed and there is no database backup: restore the database by hand")
    restart_services(say)
    r = sh(["sallyport-ctl", "apply", "--summary", f"rollback after failed update to {run.status['to']}"])
    say("nginx configuration re-applied" if r.returncode == 0 else "re-applying nginx configuration failed: "
        + (r.stdout + r.stderr).strip()[-300:])
    problem = healthy(__version__)
    if problem:
        run.finish("rollback_failed", f"{run.status['error']}; after rollback: {problem}")
        say(f"Rollback incomplete: {problem}")
    else:
        run.finish("rolled_back", run.status["error"])
        say(f"Back on {__version__}")


def apply(tag: str, user: str) -> int:
    paths.UPDATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.UPDATE_DIR, 0o700)
    lock = open(paths.UPDATE_DIR / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another update is running", file=sys.stderr)
        return 1
    run = Run(tag, user)
    say = run.say
    owner_env()
    try:
        cfg = update.load_config()
        reason = update.not_ready(cfg)
        if reason:
            raise update.UpdateError(reason)
        if update.newest([tag]) != tag:
            raise update.UpdateError(f"{tag} is not newer than the installed {__version__}")
        say(f"Fetching {tag} from {cfg.repo}")
        update.fetch_tag(cfg.repo, tag)
        info = update.verify_tag(tag)
        say(f"Signature good: signed by {info['signer']} (commit {info['commit'][:12]})")
        src = paths.UPDATE_DIR / "src" / tag
        shutil.rmtree(src, ignore_errors=True)
        src.mkdir(parents=True)
        archive = subprocess.run(["git", "--git-dir", str(update.MIRROR), "archive", "--format=tar", tag],
                                 capture_output=True, timeout=300)
        if archive.returncode != 0:
            raise update.UpdateError("git archive failed: " + archive.stderr.decode(errors="replace")[:300])
        subprocess.run(["tar", "-x", "-C", str(src)], input=archive.stdout, check=True)
        m = re.search(r'^__version__ = "([^"]+)"$', (src / "sallyport" / "__init__.py").read_text(), re.M)
        if not m or "v" + m.group(1) != tag:
            raise update.UpdateError(f"{tag} contains version {m.group(1) if m else 'unknown'}")
    except (update.UpdateError, subprocess.SubprocessError, OSError) as exc:
        say(f"Update not started: {exc}")
        run.finish("failed", str(exc))
        return 1

    backup = paths.UPDATE_DIR / "backups" / f"{dt.datetime.now():%Y%m%d-%H%M%S}-{__version__}-to-{tag}"
    try:
        backup.mkdir(parents=True)
        use_env_layout(say)
        prev_env = os.path.realpath(paths.VENV_DIR)
        (backup / "units").mkdir()
        for unit in UNIT_DIR.glob("sallyport-*"):
            if unit.suffix in (".service", ".timer"):
                shutil.copy2(unit, backup / "units" / unit.name)
        if LOGROTATE.exists():
            shutil.copy2(LOGROTATE, backup / "logrotate")
        schema_before = schema_versions()
        dump = dump_db(backup, say)
    except (update.UpdateError, subprocess.SubprocessError, OSError) as exc:
        say(f"Update not started, backup failed: {exc}")
        run.finish("failed", str(exc))
        return 1

    say(f"Installing {tag} (backup in {backup})")
    rc = run_installer(src, say)
    problem = f"installer exited with status {rc}" if rc != 0 else healthy(tag[1:])
    if problem is None:
        say(f"Updated to {tag}; all services healthy")
        run.finish("success")
        prune(paths.UPDATE_DIR / "src")
        prune(paths.UPDATE_DIR / "backups")
        notify(f"Sallyport updated to {tag}", [f"Updated from {__version__} to {tag} ({user})."])
        return 0
    say(f"Update failed: {problem}")
    run.status["error"] = problem
    rollback(run, prev_env, backup, schema_before, dump)
    notify(f"Sallyport update to {tag} failed",
           [f"{problem}.", f"Result: {run.status['state'].replace('_', ' ')} (running {__version__})."])
    return 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m sallyport.updater")
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("apply", help="install a signed release tag (run by update.launch)")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--user", default="root")
    a = p.parse_args(argv)
    if os.geteuid() != 0:
        print("the updater must run as root", file=sys.stderr)
        return 1
    return apply(a.tag, a.user)


if __name__ == "__main__":
    sys.exit(main())
