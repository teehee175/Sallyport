"""Schema creation, upgrades and least-privilege grants.

Runs as the owner role (SALLYPORT_OWNER_DB_URL / SALLYPORT_OWNER_LOG_DB_URL). Each runtime
component connects with its own role, holding only the privileges in the GRANTS tables.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Tuple

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from .models import ConfigBase, LogBase

ROLE_WEB = "sallyport_web"
ROLE_AGENT = "sallyport_agent"
ROLE_COLLECTOR = "sallyport_collector"

CRUD = "SELECT, INSERT, UPDATE, DELETE"

# table -> {role: privileges}
CONFIG_GRANTS: Dict[str, Dict[str, str]] = {
    "users": {ROLE_WEB: CRUD},
    "sessions": {ROLE_WEB: CRUD},
    "audit_log": {ROLE_WEB: "SELECT, INSERT", ROLE_AGENT: "INSERT", ROLE_COLLECTOR: "INSERT"},
    "settings": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT, INSERT, UPDATE", ROLE_COLLECTOR: "SELECT"},
    "dns_providers": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "certificates": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT, UPDATE"},
    "upstreams": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "upstream_servers": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "geo_policies": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "hosts": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "locations": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "streams": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT"},
    "bans": {ROLE_WEB: CRUD, ROLE_AGENT: "SELECT, UPDATE, DELETE", ROLE_COLLECTOR: "SELECT, INSERT, UPDATE"},
    "jobs": {ROLE_WEB: "SELECT", ROLE_AGENT: "SELECT, INSERT, UPDATE"},
    "config_revisions": {ROLE_WEB: "SELECT", ROLE_AGENT: "SELECT, INSERT, UPDATE"},
}

LOG_GRANTS: Dict[str, Dict[str, str]] = {
    "http_requests": {ROLE_WEB: "SELECT", ROLE_COLLECTOR: "SELECT, INSERT, DELETE"},
    "stream_sessions": {ROLE_WEB: "SELECT", ROLE_COLLECTOR: "SELECT, INSERT, DELETE"},
    "ip_intel": {ROLE_WEB: "SELECT", ROLE_COLLECTOR: CRUD},
}

# Versioned upgrade steps: (version, description, fn(conn)). Version 1 is create_all.
Step = Tuple[int, str, Callable[[Connection], None]]
def _http_requests_rule(c: Connection) -> None:
    c.execute(text("ALTER TABLE http_requests ADD COLUMN IF NOT EXISTS rule varchar(48)"))
    c.execute(text("CREATE INDEX IF NOT EXISTS ix_http_requests_rule_ts ON http_requests (rule, ts) "
                   "WHERE rule IS NOT NULL"))


CONFIG_STEPS: List[Step] = [
    (2, "hosts.tunnel", lambda c: c.execute(text(
        "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS tunnel boolean NOT NULL DEFAULT false"))),
    (3, "hosts.block_multipart", lambda c: c.execute(text(
        "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS block_multipart boolean NOT NULL DEFAULT false"))),
    (4, "locations.upstream_host", lambda c: c.execute(text(
        "ALTER TABLE locations ADD COLUMN IF NOT EXISTS upstream_host varchar(255)"))),
    (5, "hosts.tunnel_only", lambda c: c.execute(text(
        "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS tunnel_only boolean NOT NULL DEFAULT false"))),
]
LOG_STEPS: List[Step] = [
    (2, "http_requests.via", lambda c: c.execute(text(
        "ALTER TABLE http_requests ADD COLUMN IF NOT EXISTS via varchar(16)"))),
    (3, "http_requests.rule", _http_requests_rule),
]


def _role_exists(conn: Connection, role: str) -> bool:
    return bool(conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar())


def _apply_grants(conn: Connection, grants: Dict[str, Dict[str, str]]) -> List[str]:
    notes: List[str] = []
    roles = {r for g in grants.values() for r in g}
    present = {r for r in roles if _role_exists(conn, r)}
    for missing in sorted(roles - present):
        notes.append(f"role {missing} does not exist; skipping its grants")
    for table, by_role in grants.items():
        all_roles = ", ".join(sorted(present))
        if all_roles:
            conn.execute(text(f'REVOKE ALL ON TABLE "{table}" FROM {all_roles}'))
        for role, privs in by_role.items():
            if role in present:
                conn.execute(text(f'GRANT {privs} ON TABLE "{table}" TO {role}'))
    # Any role that inserts needs USAGE on the id sequences.
    inserters = {r for g in grants.values() for r, p in g.items() if "INSERT" in p and r in present}
    for role in sorted(inserters):
        conn.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}"))
    for role in sorted(present):
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    return notes


def _migrate(engine: Engine, component: str, base, steps: List[Step], grants) -> List[str]:
    notes: List[str] = []
    with engine.begin() as conn:
        conn.execute(
            text("CREATE TABLE IF NOT EXISTS sp_schema (component text PRIMARY KEY, version integer NOT NULL)")
        )
        conn.execute(text("SELECT pg_advisory_xact_lock(724301)"))
        current = conn.execute(
            text("SELECT version FROM sp_schema WHERE component = :c"), {"c": component}
        ).scalar()
        if current is None:
            base.metadata.create_all(conn)
            current = max([1] + [s[0] for s in steps])
            conn.execute(
                text("INSERT INTO sp_schema (component, version) VALUES (:c, :v)"),
                {"c": component, "v": current},
            )
            notes.append(f"{component}: created schema at version {current}")
        else:
            for version, desc, fn in sorted(steps):
                if version > current:
                    fn(conn)
                    conn.execute(
                        text("UPDATE sp_schema SET version = :v WHERE component = :c"),
                        {"c": component, "v": version},
                    )
                    notes.append(f"{component}: upgraded to {version} ({desc})")
                    current = version
            # Creates tables added to the models since the last run.
            base.metadata.create_all(conn)
        notes += _apply_grants(conn, grants)
    return notes


def migrate_config(engine: Engine) -> List[str]:
    return _migrate(engine, "config", ConfigBase, CONFIG_STEPS, CONFIG_GRANTS)


def migrate_logs(engine: Engine) -> List[str]:
    return _migrate(engine, "logs", LogBase, LOG_STEPS, LOG_GRANTS)
