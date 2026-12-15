"""sallyport-ctl: administrative CLI (run as root)."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
from pathlib import Path

from . import __version__, paths
from .env import apply_env_file


def _load_env() -> None:
    for name in ("owner.env", "agent.env"):
        apply_env_file(paths.ETC_DIR / name)
    # Root-only and manages users, so it connects as the schema owner role.
    if os.environ.get("SALLYPORT_OWNER_DB_URL"):
        os.environ["SALLYPORT_DB_URL"] = os.environ["SALLYPORT_OWNER_DB_URL"]
        os.environ["SALLYPORT_LOG_DB_URL"] = os.environ.get("SALLYPORT_OWNER_LOG_DB_URL") or os.environ["SALLYPORT_OWNER_DB_URL"]
    os.environ.setdefault("SALLYPORT_SECRET_KEY", "")
    web = paths.ETC_DIR / "web.env"
    if web.exists():
        from .env import load_env_file

        sk = load_env_file(web).get("SALLYPORT_SECRET_KEY")
        if sk:
            os.environ["SALLYPORT_SECRET_KEY"] = sk


def _db():
    from . import db

    return db


def cmd_init_secrets(a) -> int:
    from . import security

    paths.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    security.generate_agent_keypair()
    if not paths.PROXY_SECRET_FILE.exists():
        paths.PROXY_SECRET_FILE.write_text(secrets.token_urlsafe(32) + "\n")
    os.chmod(paths.PROXY_SECRET_FILE, 0o640)
    print("secrets present")
    return 0


def cmd_migrate(a) -> int:
    from sqlalchemy import create_engine

    from .db import migrate

    owner = os.environ.get("SALLYPORT_OWNER_DB_URL")
    owner_log = os.environ.get("SALLYPORT_OWNER_LOG_DB_URL") or owner
    if not owner:
        print("SALLYPORT_OWNER_DB_URL is not set (see /etc/sallyport/owner.env)", file=sys.stderr)
        return 2
    for note in migrate.migrate_config(create_engine(owner)):
        print(note)
    for note in migrate.migrate_logs(create_engine(owner_log)):
        print(note)
    return 0


def cmd_bootstrap(a) -> int:
    from . import settings as st
    from . import validate as v

    db = _db()
    with db.scope() as s:
        current = st.get_all(s)
        applied = []

        def setdef(key, value):
            if value in (None, "", []):
                return
            if a.force or current.get(key) in (None, "", []) or current.get(key) == st.DEFAULTS.get(key):
                st.put(s, key, value)
                applied.append(f"{key} = {value}")

        setdef("general.server_ip", a.server_ip)
        setdef("admin.listen_ip", a.listen_ip)
        if a.admin_port:
            setdef("admin.port", int(a.admin_port))
        if a.admin_cidrs:
            setdef("admin.allowed_cidrs", v.cidrs(a.admin_cidrs))
        if a.acme_email:
            setdef("acme.email", a.acme_email)
    print("\n".join(applied) or "settings already initialised")
    return 0


def cmd_get(a) -> int:
    from . import settings as st

    with _db().scope() as s:
        val = st.get(s, a.key)
    print(",".join(map(str, val)) if isinstance(val, list) else ("" if val is None else val))
    return 0


def cmd_user(a) -> int:
    from sqlalchemy import func, select

    from . import security
    from . import validate as v
    from .db.models import User, UserSession

    db = _db()
    with db.scope() as s:
        if a.action == "list":
            for u in s.execute(select(User).order_by(User.username)).scalars():
                flags = [u.role] + (["disabled"] if u.disabled else []) + (["mfa"] if u.totp_enabled else [])
                print(f"{u.username:24} {' '.join(flags)}")
            return 0
        name = v.username(a.username or "")
        u = s.execute(select(User).where(func.lower(User.username) == name)).scalar_one_or_none()
        if a.action == "add":
            if u is not None:
                print(f"user {name} already exists", file=sys.stderr)
                return 1
            pw, generated = _password(a)
            s.add(User(username=name, role=a.role, password_hash=security.hash_password(pw),
                       must_change_password=generated or a.must_change))
            print(f"created {a.role} {name}" + (f"\npassword: {pw}" if generated else ""))
            return 0
        if u is None:
            print(f"no such user {name}", file=sys.stderr)
            return 1
        if a.action == "passwd":
            pw, generated = _password(a)
            u.password_hash = security.hash_password(pw)
            u.must_change_password = generated
            u.locked_until = None
            u.failed_logins = 0
            for sess in s.execute(select(UserSession).where(UserSession.user_id == u.id)).scalars():
                s.delete(sess)
            print("password updated" + (f": {pw}" if generated else ""))
        elif a.action == "disable":
            u.disabled = True
            print("disabled")
        elif a.action == "enable":
            u.disabled = False
            u.locked_until = None
            print("enabled")
        elif a.action == "reset-mfa":
            u.totp_enabled = False
            u.totp_secret_enc = None
            print("MFA removed")
        elif a.action == "role":
            u.role = a.role
            print(f"role set to {a.role}")
    return 0


def _password(a):
    from . import validate as v

    if getattr(a, "generate", False):
        return secrets.token_urlsafe(15), True
    if getattr(a, "password_stdin", False):
        return v.password(sys.stdin.readline().rstrip("\n")), False
    while True:
        p1 = getpass.getpass("Password (min 12 chars): ")
        p2 = getpass.getpass("Repeat: ")
        if p1 != p2:
            print("passwords differ")
            continue
        try:
            return v.password(p1), False
        except v.ValidationError as exc:
            print(exc)


def _agent(cmd, args=None, timeout=300):
    from .agent import client

    return client.call(cmd, args, user=f"cli:{os.environ.get('SUDO_USER') or 'root'}", timeout=timeout)


def cmd_apply(a) -> int:
    if a.local:
        from .agent import apply

        res = apply.apply(user="cli", summary=a.summary or "applied from CLI", log_fn=print)
    else:
        res = _agent("apply", {"summary": a.summary or "applied from CLI"})
        print(res.get("output", ""))
    return 0 if res.get("ok") else 1


def cmd_preview(a) -> int:
    from .agent import apply

    res = apply.preview()
    for w in res["warnings"]:
        print(f"warning: {w}")
    print(res["diff"] or "(no changes)")
    print("nginx -t:", "ok" if res["test_ok"] else "FAILED\n" + res["test_output"])
    return 0 if res["test_ok"] else 1


def cmd_status(a) -> int:
    res = _agent("status", timeout=60)
    print(json.dumps(res, indent=2, default=str))
    return 0


def cmd_geo_update(a) -> int:
    from . import db, geo
    from . import settings as st
    from .agent import apply

    with db.scope() as s:
        values = st.get_all(s)
    geo.update(city=bool(values.get("geo.city", True)), ipv6=bool(values.get("geo.ipv6")), log_fn=print)
    print(apply.refresh_geo_tables())
    return 0


def cmd_restore_original(a) -> int:
    from .agent import apply

    res = apply.restore_original()
    print(res.get("output", ""))
    return 0 if res.get("ok") else 1


def cmd_update(a) -> int:
    from . import update

    if a.status:
        print(json.dumps(update.read_status(), indent=2, default=str))
        return 0
    tag = a.tag
    if not tag or a.check:
        res = update.check()
        from . import db
        from . import settings as st

        with db.scope() as s:
            st.put(s, "update.last_check", res)
        if res["error"]:
            print(f"check failed: {res['error']}")
            return 1
        if not res["available"]:
            print(f"Sallyport {res['current']} is the latest release.")
            return 0
        print(f"{res['latest']} is available (installed {res['current']}), signed by {res['signer']}.")
        if res["notes"]:
            print("\n" + res["notes"] + "\n")
        if a.check:
            return 0
        tag = res["latest"]
    if not a.yes and input(f"Install {tag} now? [y/N] ").strip().lower() not in ("y", "yes"):
        return 1
    started = update.now_iso()
    try:
        update.launch(tag, "cli:" + getpass.getuser())
    except update.UpdateError as exc:
        print(f"update not started: {exc}")
        return 1
    print(f"Updating to {tag} in the {paths.UPDATE_UNIT} unit; Ctrl-C stops watching, not the update.")
    return _follow_update(started)


def _follow_update(started: str) -> int:
    import time

    from . import update

    shown = 0
    while True:
        st = update.read_status()
        if (st.get("started") or "") >= started:
            log = st.get("log") or []
            for line in log[min(shown, len(log)):]:
                print(line)
            shown = len(log)
            if st.get("state") != "running" and not update.running():
                print(f"result: {st.get('state', 'unknown').replace('_', ' ')}")
                return 0 if st.get("state") == "success" else 1
        elif not update.running() and time.time() > _ts(started) + 30:
            print(f"the update did not start; see journalctl -u {paths.UPDATE_UNIT}")
            return 1
        time.sleep(1)


def _ts(iso: str) -> float:
    import datetime as dt

    return dt.datetime.fromisoformat(iso).timestamp()


def set_env_key(path: Path, key: str, value: str) -> None:
    """Insert or replace KEY=value in a systemd EnvironmentFile, keeping other lines."""
    lines = path.read_text().splitlines() if path.exists() else []
    out, done = [], False
    for line in lines:
        if line.split("=", 1)[0].strip() == key:
            out.append(f"{key}={value}")
            done = True
        else:
            out.append(line)
    if not done:
        out.append(f"{key}={value}")
    path.write_text("\n".join(out) + "\n")


ROLE_FILES = {
    "sallyport_web": "web.env",
    "sallyport_collector": "collector.env",
    "sallyport_agent": "agent.env",
    "sallyport_owner": "owner.env",
}


def cmd_provision_db(a) -> int:
    """Create roles and the database on a PostgreSQL server and point the env files at it."""
    from urllib.parse import quote, urlsplit

    from sqlalchemy import create_engine, text

    admin = a.admin_url
    if admin.startswith("postgresql://") or admin.startswith("postgres://"):
        admin = "postgresql+psycopg://" + admin.split("://", 1)[1]
    parts = urlsplit(admin)
    host = parts.hostname or "localhost"
    port = parts.port or 5432
    eng = create_engine(admin, isolation_level="AUTOCOMMIT")
    passwords = {}
    with eng.connect() as conn:
        for role in ROLE_FILES:
            pw = secrets.token_urlsafe(24)
            passwords[role] = pw
            exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar()
            verb = "ALTER" if exists else "CREATE"
            # DDL cannot take bind parameters; token_urlsafe output is [A-Za-z0-9_-] so quoting is safe.
            conn.execute(text(f"{verb} ROLE {role} LOGIN PASSWORD '{pw}'"))
        if not conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :d"), {"d": a.dbname}).scalar():
            conn.execute(text(f'CREATE DATABASE "{a.dbname}" OWNER sallyport_owner'))
        conn.execute(text(f'REVOKE ALL ON DATABASE "{a.dbname}" FROM PUBLIC'))
        conn.execute(text(f'GRANT CONNECT ON DATABASE "{a.dbname}" TO sallyport_web, sallyport_agent, sallyport_collector'))
    keys = {"config": ["SALLYPORT_DB_URL"], "log": ["SALLYPORT_LOG_DB_URL"], "both": ["SALLYPORT_DB_URL", "SALLYPORT_LOG_DB_URL"]}[a.kind]
    query = f"?sslmode={a.sslmode}" if a.sslmode else ""
    for role, fname in ROLE_FILES.items():
        url = f"postgresql+psycopg://{role}:{quote(passwords[role], safe='')}@{host}:{port}/{a.dbname}{query}"
        path = paths.ETC_DIR / fname
        for key in keys:
            k = key.replace("SALLYPORT_", "SALLYPORT_OWNER_") if role == "sallyport_owner" else key
            set_env_key(path, k, url)
    print(f"provisioned {a.dbname} on {host}:{port} for {a.kind}; env files updated in {paths.ETC_DIR}")
    return 0


def cmd_tunnel_token(a) -> int:
    from .agent import tunnel

    print(tunnel.connector_token())
    return 0


def cmd_doctor(a) -> int:
    from .agent import legacy, system

    ok = True

    def check(label, good, detail=""):
        nonlocal ok
        ok = ok and good
        print(f"[{'ok' if good else '!!'}] {label}{(': ' + detail) if detail else ''}")

    check("running as root", os.geteuid() == 0)
    check("nginx binary", Path(paths.NGINX_BIN).exists(), paths.NGINX_BIN)
    check("nginx active", system.nginx_active())
    t = system.nginx_test()
    check("nginx -t", t.ok, "" if t.ok else t.out)
    check("SELinux", True, system.selinux_mode())
    for port, proto in ((80, "tcp"), (443, "tcp")):
        check(f"SELinux port {proto}/{port}", system.selinux_port_type(port, proto) == "http_port_t",
              system.selinux_port_type(port, proto) or "unlabelled")
    check("firewalld", system.firewalld_running())
    for svc in system.service_states():
        check(f"conflicting service {svc['name']}", svc["active"] != "active", f"{svc['active']}/{svc['enabled']}")
    for c in system.port_conflicts({(80, "tcp"), (443, "tcp")}):
        check("port conflict", False, c)
    try:
        _agent("ping", timeout=5)
        check("agent socket", True)
    except Exception as exc:
        check("agent socket", False, str(exc))
    try:
        from . import db
        from sqlalchemy import text

        with db.scope() as s:
            s.execute(text("SELECT 1"))
        with db.scope("log") as s:
            s.execute(text("SELECT 1"))
        check("databases", True)
    except Exception as exc:
        check("databases", False, str(exc))
    den = system.recent_denials()
    check("SELinux denials (today)", not den, f"{len(den)} found" if den else "")
    for line in den[-5:]:
        print("     ", line[:200])
    for e in legacy.scan():
        if e["enabled"]:
            names = ", ".join(n for srv in e["servers"] for n in srv["server_name"]) or "-"
            print(f"     legacy {Path(e['path']).parent.name}/{e['name']}: {names}")
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sallyport-ctl", description=f"Sallyport {__version__} administration")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-secrets", help="create agent keypair and proxy secret").set_defaults(fn=cmd_init_secrets)
    sub.add_parser("migrate", help="create/upgrade database schema and grants").set_defaults(fn=cmd_migrate)
    b = sub.add_parser("bootstrap", help="initial settings")
    b.add_argument("--server-ip")
    b.add_argument("--listen-ip")
    b.add_argument("--admin-port")
    b.add_argument("--admin-cidrs")
    b.add_argument("--acme-email")
    b.add_argument("--force", action="store_true")
    b.set_defaults(fn=cmd_bootstrap)
    g = sub.add_parser("get", help="print a setting, e.g. admin.allowed_cidrs")
    g.add_argument("key")
    g.set_defaults(fn=cmd_get)
    u = sub.add_parser("user", help="manage panel users")
    u.add_argument("action", choices=["list", "add", "passwd", "disable", "enable", "reset-mfa", "role"])
    u.add_argument("username", nargs="?")
    u.add_argument("--role", default="admin", choices=["admin", "operator", "viewer"])
    u.add_argument("--generate", action="store_true", help="generate a random password (must change at login)")
    u.add_argument("--password-stdin", action="store_true")
    u.add_argument("--must-change", action="store_true")
    u.set_defaults(fn=cmd_user)
    ap = sub.add_parser("apply", help="render, validate and apply the configuration")
    ap.add_argument("--summary")
    ap.add_argument("--local", action="store_true", help="run in-process instead of via the agent")
    ap.set_defaults(fn=cmd_apply)
    sub.add_parser("preview", help="show the pending diff and run nginx -t").set_defaults(fn=cmd_preview)
    sub.add_parser("status", help="agent status as JSON").set_defaults(fn=cmd_status)
    sub.add_parser("geo-update", help="download DB-IP Lite databases now").set_defaults(fn=cmd_geo_update)
    sub.add_parser("restore-original", help="put back the pre-sallyport nginx.conf").set_defaults(fn=cmd_restore_original)
    sub.add_parser("doctor", help="check the installation").set_defaults(fn=cmd_doctor)
    sub.add_parser("tunnel-token", help="print the tunnel token for a connector on another machine "
                                        "(automatic mode)").set_defaults(fn=cmd_tunnel_token)
    up = sub.add_parser("update", help="check for and install signed releases")
    up.add_argument("--check", action="store_true", help="only look for a new release")
    up.add_argument("--tag", help="install this release tag instead of the newest one")
    up.add_argument("--yes", action="store_true", help="install without asking")
    up.add_argument("--status", action="store_true", help="show the last update's result and log")
    up.set_defaults(fn=cmd_update)
    pd = sub.add_parser("provision-db", help="create roles/database on a remote PostgreSQL server")
    pd.add_argument("--admin-url", required=True, help="postgresql://superuser:pw@host:5432/postgres")
    pd.add_argument("--dbname", default="sallyport")
    pd.add_argument("--kind", choices=["config", "log", "both"], default="both")
    pd.add_argument("--sslmode", default="require")
    pd.set_defaults(fn=cmd_provision_db)
    a = p.parse_args(argv)
    if a.cmd not in ("init-secrets", "provision-db"):
        _load_env()
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    sys.exit(main())
