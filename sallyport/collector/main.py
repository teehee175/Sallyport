"""Tails nginx JSON logs, enriches and stores them, and auto-bans abusers.

Runs unprivileged as `sallyport-col`; the only agent command it may call is `bans.sync`.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import os
import signal
import socket
import threading
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import delete, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from .. import db, exploits, geo, paths
from .. import settings as settings_mod
from ..agent import client as agent
from ..db.models import AuditLog, Ban, HttpRequest, IpIntel, StreamSession, utcnow
from .enrich import Enricher, IpWindow, RDNSVerifier
from .tail import Tailer, load_state, save_state

log = logging.getLogger("sallyport.collector")


SYNC_GATHER = 1.0  # seconds to collect bans from the same burst
SYNC_MIN_GAP = 5.0  # minimum seconds between nginx reloads

class SyslogForwarder:
    """RFC 5424 forwarding of enriched events (one JSON document per message)."""

    def __init__(self) -> None:
        self.cfg: Optional[tuple] = None
        self.sock: Optional[socket.socket] = None
        self.hostname = socket.gethostname()

    def configure(self, enabled: bool, host: str, port: int, proto: str) -> None:
        cfg = (enabled, host, int(port or 514), proto) if enabled and host else None
        if cfg != self.cfg:
            self.close()
            self.cfg = cfg

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def send(self, kind: str, row: dict) -> None:
        if not self.cfg:
            return
        _, host, port, proto = self.cfg
        body = json.dumps({"type": kind, **row}, default=str, separators=(",", ":"))
        ts = row.get("ts")
        stamp = ts.isoformat() if isinstance(ts, dt.datetime) else dt.datetime.now(dt.timezone.utc).isoformat()
        msg = f"<134>1 {stamp} {self.hostname} sallyport - {kind} - {body}".encode()
        try:
            if proto == "tcp":
                if self.sock is None:
                    self.sock = socket.create_connection((host, port), timeout=5)
                self.sock.sendall(f"{len(msg)} ".encode() + msg)
            else:
                if self.sock is None:
                    self.sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
                self.sock.sendto(msg[:8000], (host, port))
        except OSError as exc:
            log.warning("syslog forward failed: %s", exc)
            self.close()


class Collector:
    def __init__(self) -> None:
        paths.COLLECTOR_STATE_DIR.mkdir(parents=True, exist_ok=True)
        self.state_file = paths.COLLECTOR_STATE_DIR / "tail-state.json"
        self.state = load_state(self.state_file)
        self.http_tail = Tailer(paths.HTTP_LOG, self.state, "http")
        self.stream_tail = Tailer(paths.STREAM_LOG, self.state, "stream")
        self.settings: Dict[str, Any] = dict(settings_mod.DEFAULTS)
        self.window = IpWindow()
        self.rdns = RDNSVerifier()
        self.enricher = Enricher(geo.GeoLookup(), self.rdns, self.window)
        self.syslog = SyslogForwarder()
        self.banned: Dict[str, float] = {}  # ip -> expiry epoch (local view)
        self.ban_hits: Dict[str, int] = {}
        self.restarted: Dict[str, float] = {}  # ip -> last restart epoch
        self.exempt: List[ipaddress._BaseNetwork] = []
        self.stop = threading.Event()
        self.last: Dict[str, float] = {}
        self._sync_pending = threading.Event()
        threading.Thread(target=self._ban_sync_loop, daemon=True, name="ban-sync").start()

    def due(self, name: str, every: float) -> bool:
        now = time.time()
        if now - self.last.get(name, 0) >= every:
            self.last[name] = now
            return True
        return False

    def reload_settings(self) -> None:
        with db.scope() as s:
            self.settings = settings_mod.get_all(s)
            now = utcnow()
            self.banned = {}
            for b in s.execute(select(Ban)).scalars():
                if b.expires_at is None or b.expires_at > now:
                    self.banned[b.cidr] = b.expires_at.timestamp() if b.expires_at else float("inf")
        st = self.settings
        self.window.window_s = max(60, int(st.get("autoban.window_minutes") or 10) * 60)
        self.enricher.store_query = bool(st.get("logs.store_query"))
        nets = list(st.get("autoban.exempt_cidrs") or []) + list(st.get("admin.allowed_cidrs") or [])
        self.exempt = []
        for n in nets:
            try:
                self.exempt.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        self.syslog.configure(bool(st.get("logs.syslog_enabled")), str(st.get("logs.syslog_host") or ""),
                              int(st.get("logs.syslog_port") or 514), str(st.get("logs.syslog_proto") or "udp"))

    def retention(self) -> None:
        days = max(1, int(self.settings.get("logs.retention_days") or 30))
        cutoff = utcnow() - dt.timedelta(days=days)
        total = 0
        for table in (HttpRequest.__table__, StreamSession.__table__):
            while not self.stop.is_set():
                with db.scope("log") as s:
                    ids = select(table.c.id).where(table.c.ts < cutoff).limit(20000).scalar_subquery()
                    n = s.execute(delete(table).where(table.c.id.in_(ids))).rowcount
                total += n or 0
                if not n:
                    break
        if total:
            log.info("retention: removed %d rows older than %d days", total, days)

    def persist_intel(self) -> None:
        rows = []
        while self.rdns.results:
            ip, rdns, verified, fake = self.rdns.results.popleft()
            rows.append({"ip": ip, "rdns": rdns, "verified_bot": verified, "fake_bot": fake,
                         "rdns_checked_at": utcnow(), "last_seen": utcnow()})
        if not rows:
            return
        stmt = pg_insert(IpIntel.__table__).values(rows)
        stmt = stmt.on_conflict_do_update(
            index_elements=["ip"],
            set_={k: stmt.excluded[k] for k in ("rdns", "verified_bot", "fake_bot", "rdns_checked_at", "last_seen")},
        )
        with db.scope("log") as s:
            s.execute(stmt)

    def flush_ban_hits(self) -> None:
        if not self.ban_hits:
            return
        hits, self.ban_hits = self.ban_hits, {}
        with db.scope() as s:
            for cidr, n in hits.items():
                s.execute(update(Ban).where(Ban.cidr == cidr).values(hits=Ban.hits + n))

    def _exempt(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(a in n for n in self.exempt)

    def maybe_ban(self, ip: str, row: dict, counts: Dict[str, int]) -> None:
        st = self.settings
        if not st.get("autoban.enabled", True) or ip in self.banned or self._exempt(ip):
            return
        reason = None
        minutes = int(st.get("autoban.ban_minutes") or 1440)
        exploit_minutes = int(st.get("autoban.exploit_ban_minutes") or 0)
        if counts["first_hit"] and exploit_minutes:
            reason = f"exploit: {exploits.label(row['rule'])}"
            minutes = exploit_minutes
        elif counts["probe"] >= int(st.get("autoban.probe_threshold") or 5):
            reason = f"{counts['probe']} vulnerability probes"
        elif counts["scanner"] >= int(st.get("autoban.scanner_threshold") or 3):
            reason = f"scanner user-agent ({row.get('bot_name')})"
        elif counts["catchall"] >= int(st.get("autoban.catchall_threshold") or 15):
            reason = f"{counts['catchall']} requests to unknown hosts"
        elif counts["error"] >= int(st.get("autoban.error_threshold") or 60):
            reason = f"{counts['error']} client errors"
        if not reason:
            return
        with db.scope() as s:
            prior = s.execute(select(Ban).where(Ban.cidr == ip)).scalar_one_or_none()
            # Repeat offenders get exponentially longer bans (capped at 30 days).
            strikes = 0
            if prior is not None:
                if prior.source == "manual":
                    return
                strikes = int((prior.reason or "").count("[repeat]")) + 1
            duration = dt.timedelta(minutes=min(minutes * (2 ** strikes), 30 * 1440))
            expires = utcnow() + duration
            reason_txt = (reason + (" [repeat]" * strikes))[:255]
            stmt = pg_insert(Ban.__table__).values(
                cidr=ip, reason=reason_txt, source="auto", created_by="collector",
                created_at=utcnow(), expires_at=expires, hits=0,
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["cidr"],
                set_={"reason": reason_txt, "expires_at": expires, "created_at": utcnow()},
                where=(Ban.__table__.c.source == "auto"),
            )
            s.execute(stmt)
            s.add(AuditLog(username="collector", action="ban.auto", target=ip,
                           detail={"reason": reason_txt, "minutes": int(duration.total_seconds() // 60)}))
        self.banned[ip] = expires.timestamp()
        log.warning("auto-banned %s for %s: %s", ip, duration, reason_txt)
        self._sync_pending.set()

    def maybe_restart(self, ip: str, row: dict, counts: Dict[str, int]) -> None:
        st = self.settings
        if not st.get("autoban.restart_on_repeat", True) or self._exempt(ip):
            return
        if time.time() - self.restarted.get(ip, 0) < 900:
            return
        # Same triggers as a new ban, minus client errors (every banned request is a 444).
        if counts["first_hit"] and int(st.get("autoban.exploit_ban_minutes") or 0):
            reason = f"exploit: {exploits.label(row['rule'])}"
        elif counts["probe"] >= int(st.get("autoban.probe_threshold") or 5):
            reason = f"{counts['probe']} vulnerability probes"
        elif counts["scanner"] >= int(st.get("autoban.scanner_threshold") or 3):
            reason = f"scanner user-agent ({row.get('bot_name')})"
        elif counts["catchall"] >= int(st.get("autoban.catchall_threshold") or 15):
            reason = f"{counts['catchall']} requests to unknown hosts"
        else:
            return
        self.restarted[ip] = time.time()
        with db.scope() as s:
            ban = s.execute(select(Ban).where(Ban.cidr == ip)).scalar_one_or_none()
            if ban is None or ban.expires_at is None or ban.created_at is None:
                return
            duration = ban.expires_at - ban.created_at
            now = utcnow()
            expires = now + duration
            if duration.total_seconds() <= 0 or expires <= ban.expires_at:
                return
            old = ban.expires_at
            ban.created_at, ban.expires_at = now, expires
            s.add(AuditLog(username="collector", action="ban.restart", target=ip,
                           detail={"reason": reason, "minutes": int(duration.total_seconds() // 60),
                                   "old_expiry": old.isoformat(), "new_expiry": expires.isoformat()}))
        self.banned[ip] = expires.timestamp()
        log.warning("ban on %s restarted for %s: %s", ip, duration, reason)

    def _ban_sync_loop(self) -> None:
        last = 0.0
        while not self.stop.is_set():
            if self._sync_pending.wait(5):
                time.sleep(max(SYNC_GATHER, last + SYNC_MIN_GAP - time.monotonic()))  # first ban fast, bursts batched
                self._sync_pending.clear()
                last = time.monotonic()
                try:
                    res = agent.call("bans.sync", timeout=60)
                    log.info("bans.sync: %s", res.get("output") if isinstance(res, dict) else res)
                except agent.AgentError as exc:
                    log.error("bans.sync failed: %s", exc)
                    self._sync_pending.set()
                    time.sleep(30)

    def process(self) -> int:
        http_lines = self.http_tail.read_lines()
        stream_lines = self.stream_tail.read_lines()
        if not http_lines and not stream_lines:
            return 0
        http_rows, stream_rows = [], []
        now = time.time()
        for raw in http_lines:
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            res = self.enricher.http(rec)
            if not res:
                continue
            row, counts = res
            http_rows.append(row)
            ip = row["client_ip"]
            if row["blocked"] == "ban":
                exp = self.banned.get(ip)
                if exp is not None and exp > now:
                    self.ban_hits[ip] = self.ban_hits.get(ip, 0) + 1
                    try:
                        self.maybe_restart(ip, row, counts)
                    except Exception:
                        log.exception("ban restart for %s failed; continuing", ip)
            else:
                try:
                    self.maybe_ban(ip, row, counts)
                except Exception:
                    log.exception("auto-ban for %s failed; continuing", ip)
        for raw in stream_lines:
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            row = self.enricher.stream(rec)
            if row:
                stream_rows.append(row)
        try:
            if http_rows:
                with db.scope("log") as s:
                    s.execute(insert(HttpRequest.__table__), http_rows)
            if stream_rows:
                with db.scope("log") as s:
                    s.execute(insert(StreamSession.__table__), stream_rows)
        except Exception:
            # Keep the lines: re-read them on the next attempt instead of losing them.
            self.http_tail.rewind()
            self.stream_tail.rewind()
            raise
        self.http_tail.commit()
        self.stream_tail.commit()
        for r in http_rows:
            self.syslog.send("http", r)
        for r in stream_rows:
            self.syslog.send("stream", r)
        save_state(self.state_file, self.state)
        return len(http_rows) + len(stream_rows)

    def run(self) -> None:
        log.info("collector started; tailing %s and %s", paths.HTTP_LOG, paths.STREAM_LOG)
        backoff = 1.0
        while not self.stop.is_set():
            try:
                if self.due("settings", 60):
                    self.reload_settings()
                n = self.process()
                if self.due("intel", 15):
                    self.persist_intel()
                    self.flush_ban_hits()
                if self.due("retention", 3600):
                    self.retention()
                backoff = 1.0
                if n == 0:
                    self.stop.wait(1.0)
            except Exception:
                log.exception("collector loop error; retrying in %.0fs", backoff)
                self.stop.wait(backoff)
                backoff = min(backoff * 2, 60)


def main() -> None:
    logging.basicConfig(level=os.environ.get("SALLYPORT_LOG_LEVEL", "INFO"),
                        format="%(levelname)s %(name)s: %(message)s")
    c = Collector()

    def _term(signum, frame):
        c.stop.set()

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    c.run()
    save_state(c.state_file, c.state)
    db.dispose_all()


if __name__ == "__main__":
    main()
