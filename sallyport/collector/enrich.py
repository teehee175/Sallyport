"""Turn raw nginx JSON log lines into enriched rows: device info, geo, bot score."""
from __future__ import annotations

import collections
import concurrent.futures
import datetime as dt
import functools
import ipaddress
import re
import socket
import threading
import time
from typing import Any, Deque, Dict, Optional, Tuple
from urllib.parse import urlsplit

from .. import bots

DATACENTER_ORG = re.compile(
    r"amazon|\baws\b|google|microsoft|azure|digitalocean|\bovh|hetzner|linode|akamai|vultr|choopa|contabo|"
    r"tencent|alibaba|aliyun|oracle|scaleway|leaseweb|\bm247|psychz|hostinger|ionos|godaddy|fastly|datacamp|"
    r"cdn77|colocrossing|quadranet|hostwinds|frantech|buyvm|ponynet|selectel|timeweb|kamatera|upcloud|"
    r"g-?core|zenlayer|packet|equinix|rackspace|softlayer|huawei|bytedance|byteplus|stark industries|"
    r"pfcloud|aeza|mevspace|clouvider|hosting|data ?cent(?:er|re)|\bvps\b|\bcloud\b|server",
    re.I,
)
STATIC_EXT = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|json|xml|txt)$", re.I)
TV_RE = re.compile(r"smart-?tv|tizen|web0s|webos|appletv|roku|bravia|hbbtv|crkey", re.I)
CONSOLE_RE = re.compile(r"playstation|xbox|nintendo", re.I)
INVALID_STATUSES = {400, 408, 414, 431, 494}
CLOUDFLARE_ASN = 13335
DESKTOP_OS = {"Windows", "Mac OS X", "macOS", "Linux", "Ubuntu", "Chrome OS", "ChromeOS", "Fedora", "Debian", "FreeBSD"}


def _num(v: Any) -> Optional[float]:
    if v in (None, "", "-"):
        return None
    try:
        return float(str(v).split(",")[-1].split(":")[-1].strip())
    except ValueError:
        return None


def _s(v: Any, n: int) -> Optional[str]:
    if v in (None, "", "-"):
        return None
    return str(v)[:n]


@functools.lru_cache(maxsize=4096)
def parse_ua(ua: str) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], Optional[str], Optional[str], Optional[str]]:
    """(browser, browser_version, os, os_version, device_family, brand, model)."""
    if not ua:
        return (None,) * 7  # type: ignore[return-value]
    from ua_parser import parse

    try:
        r = parse(ua)
    except Exception:
        return (None,) * 7  # type: ignore[return-value]
    b = r.user_agent
    o = r.os
    d = r.device
    bv = ".".join(x for x in (b.major, b.minor) if x) if b else None
    ov = ".".join(x for x in (o.major, o.minor) if x) if o else None
    return (
        b.family if b and b.family != "Other" else None,
        bv or None,
        o.family if o and o.family != "Other" else None,
        ov or None,
        d.family if d and d.family != "Other" else None,
        d.brand if d else None,
        d.model if d else None,
    )


def device_type(ua: str, os_family: Optional[str], dev_family: Optional[str], ch_mobile: str, is_bot: bool) -> str:
    if is_bot or dev_family == "Spider":
        return "bot"
    low = (ua or "").lower()
    if TV_RE.search(low):
        return "tv"
    if CONSOLE_RE.search(low):
        return "console"
    if "ipad" in low or "tablet" in low or ("android" in low and "mobile" not in low):
        return "tablet"
    if ch_mobile == "?1" or "mobi" in low or "iphone" in low or os_family in ("iOS", "Android"):
        return "mobile"
    if os_family in DESKTOP_OS or ch_mobile == "?0":
        return "desktop"
    return "other"


class RDNSVerifier:
    """Forward-confirmed reverse DNS for crawlers that claim to be search engines."""

    def __init__(self, workers: int = 4):
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rdns")
        self.cache: Dict[str, Tuple[float, Optional[str], bool]] = {}  # ip -> (ts, rdns, verified)
        self.pending: set = set()
        self.lock = threading.Lock()
        self.results: Deque[Tuple[str, Optional[str], Optional[str], Optional[str]]] = collections.deque()

    def check(self, ip: str, sig: bots.Sig) -> Optional[bool]:
        """None = unknown yet (lookup queued); True/False = verified/fake."""
        with self.lock:
            hit = self.cache.get(ip)
            if hit and time.time() - hit[0] < 86400:
                return hit[2]
            if ip in self.pending:
                return None
            self.pending.add(ip)
        self.pool.submit(self._lookup, ip, sig)
        return None

    def _lookup(self, ip: str, sig: bots.Sig) -> None:
        name: Optional[str] = None
        ok = False
        try:
            name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
            if sig.verify and any(name.endswith(sfx) for sfx in sig.verify):
                fwd = {ai[4][0] for ai in socket.getaddrinfo(name, None)}
                ok = ip in fwd
        except (OSError, UnicodeError):
            pass
        with self.lock:
            self.cache[ip] = (time.time(), name, ok)
            self.pending.discard(ip)
            if len(self.cache) > 50000:
                for k in list(self.cache)[:10000]:
                    self.cache.pop(k, None)
        self.results.append((ip, name, sig.name if ok else None, None if ok else sig.name))


class IpWindow:
    """Sliding per-IP counters for rate/behaviour heuristics and auto-ban."""

    def __init__(self, window_s: int = 600, max_ips: int = 50000):
        self.window_s = window_s
        self.max_ips = max_ips
        self.events: "collections.OrderedDict[str, Deque[Tuple[float, int]]]" = collections.OrderedDict()

    PROBE, CATCHALL, SCANNER, ERROR, BLOCKED = 1, 2, 4, 8, 16

    def add(self, ip: str, ts: float, flags: int) -> Dict[str, int]:
        dq = self.events.get(ip)
        if dq is None:
            dq = collections.deque()
            self.events[ip] = dq
            if len(self.events) > self.max_ips:
                self.events.popitem(last=False)
        else:
            self.events.move_to_end(ip)
        dq.append((ts, flags))
        cutoff = ts - self.window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        counts = {"total": len(dq), "probe": 0, "catchall": 0, "scanner": 0, "error": 0, "blocked": 0,
                  "last_min": 0}
        for t, f in dq:
            if f & self.PROBE:
                counts["probe"] += 1
            if f & self.CATCHALL:
                counts["catchall"] += 1
            if f & self.SCANNER:
                counts["scanner"] += 1
            if f & self.ERROR:
                counts["error"] += 1
            if f & self.BLOCKED:
                counts["blocked"] += 1
            if t >= ts - 60:
                counts["last_min"] += 1
        return counts


def _ts(rec: dict) -> dt.datetime:
    try:
        return dt.datetime.fromtimestamp(float(rec.get("msec")), dt.timezone.utc)
    except (TypeError, ValueError):
        try:
            return dt.datetime.fromisoformat(str(rec.get("ts")))
        except ValueError:
            return dt.datetime.now(dt.timezone.utc)


def _valid_ip(ip: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(ip)))
    except ValueError:
        return None


class Enricher:
    def __init__(self, geo_lookup, rdns: RDNSVerifier, window: IpWindow, store_query: bool = False):
        self.geo = geo_lookup
        self.rdns = rdns
        self.window = window
        self.store_query = store_query
        self._geo_cache: "collections.OrderedDict[str, dict]" = collections.OrderedDict()

    def geo_for(self, ip: str) -> dict:
        hit = self._geo_cache.get(ip)
        if hit is not None:
            self._geo_cache.move_to_end(ip)
            return hit
        try:
            g = self.geo.lookup(ip) if self.geo else {}
        except Exception:
            g = {}
        self._geo_cache[ip] = g
        if len(self._geo_cache) > 20000:
            self._geo_cache.popitem(last=False)
        return g

    def http(self, rec: dict) -> Optional[Tuple[dict, Dict[str, int]]]:
        ip = _valid_ip(rec.get("ip"))
        if ip is None:
            return None
        ts = _ts(rec)
        uri = str(rec.get("uri") or "")
        path, _, query = uri.partition("?")
        ua = str(rec.get("ua") or "")
        route = _s(rec.get("route"), 32)
        status = int(_num(rec.get("st")) or 0)
        blocked = _s(rec.get("blk"), 16)
        if blocked == "catchall":
            blocked = "catchall" if status in (444, 403, 404) else None
        if not route:
            # No server block ran: nginx rejected it first (bad request line or Host, oversized headers).
            if status in INVALID_STATUSES:
                route, blocked = "invalid", "malformed"
            else:
                route = "legacy"
        unknown_host = route in ("catchall", "invalid")
        sig = bots.match_signature(ua)
        browser, bver, os_f, os_v, dev_f, brand, model = parse_ua(ua)
        chp = str(rec.get("chp") or "").strip('"')
        if chp and not os_f:
            os_f = chp[:64]
        g = self.geo_for(ip)
        rule = _s(rec.get("rule"), 48)
        # A probe path only counts if refused: with the shield off the host serves it on purpose (e.g. wp-admin).
        probe = bool(rule) or (bool(blocked or unknown_host) and bots.is_probe(path))
        crawler_unproven = False
        score = 0
        bot_name = sig.name if sig else None
        bot_cat = sig.category if sig else None
        if not ua:
            score += 45
            bot_cat = bot_cat or "no-ua"
        if sig:
            if sig.category == "scanner":
                score = 100
            elif sig.category in ("tool", "headless"):
                score = max(score, 80)
            else:
                score = max(score, 90)
            if sig.verify:
                verdict = self.rdns.check(ip, sig)
                crawler_unproven = verdict is not False
                if verdict is True:
                    bot_cat = sig.category + "-verified"
                elif verdict is False:
                    bot_cat = "fake-bot"
                    bot_name = f"fake {sig.name}"
                    score = 100
        elif ua:
            if not ua.startswith("Mozilla/"):
                score += 25
            if not rec.get("al") and rec.get("m") == "GET" and not STATIC_EXT.search(path):
                score += 15
            if g.get("as_org") and DATACENTER_ORG.search(g["as_org"]):
                score += 30
            m = re.search(r"Chrome/(\d+)", ua)
            if m and int(m.group(1)) < 100:
                score += 20
        if probe:
            score += 50
        if unknown_host:
            score += 30
        flags = 0
        if probe:
            flags |= IpWindow.PROBE
        if unknown_host:
            flags |= IpWindow.CATCHALL
        if sig and sig.category == "scanner":
            flags |= IpWindow.SCANNER
        if 400 <= status < 500 and status not in (401, 429):
            flags |= IpWindow.ERROR
        if blocked:
            flags |= IpWindow.BLOCKED
        counts = self.window.add(ip, ts.timestamp(), flags)
        # First-hit bans must not be triggerable for someone else (embedded <img>, planted crawler links, Cloudflare IPs).
        # Those requests are still dropped, and repeat offenders still reach the probe threshold.
        counts["first_hit"] = int(bool(rule) and not crawler_unproven
                                  and _s(rec.get("sfs"), 16) in (None, "none")
                                  and g.get("asn") != CLOUDFLARE_ASN)
        if counts["last_min"] > 120:
            score += 20
        if counts["total"] >= 20 and counts["error"] / counts["total"] > 0.5:
            score += 20
        score = min(score, 100)
        is_bot = sig is not None or score >= 50
        if probe and not bot_cat:
            bot_cat = "prober"
        ref = _s(rec.get("ref"), 1024)
        ref_host = None
        if ref:
            try:
                ref_host = (urlsplit(ref).hostname or "")[:255] or None
            except ValueError:
                ref_host = None
        al = str(rec.get("al") or "")
        lang = al.split(",")[0].split(";")[0].strip()[:32] or None
        row = {
            "ts": ts,
            "host": _s((rec.get("host") or "").lower(), 255),
            "route": route,
            "method": _s(rec.get("m"), 16),
            "scheme": _s(rec.get("scheme"), 8),
            "path": path[:2048] or "/",
            "query": query[:2048] if (self.store_query and query) else None,
            "status": status,
            "bytes_sent": int(_num(rec.get("bytes")) or 0),
            "request_time": _num(rec.get("rt")),
            "upstream_addr": _s(rec.get("up"), 255),
            "upstream_status": _s(rec.get("ust"), 32),
            "upstream_time": _num(rec.get("urt")),
            "client_ip": ip,
            "country": g.get("country"),
            "region": _s(g.get("region"), 128),
            "city": _s(g.get("city"), 128),
            "latitude": g.get("latitude"),
            "longitude": g.get("longitude"),
            "asn": g.get("asn"),
            "as_org": _s(g.get("as_org"), 255),
            "user_agent": ua[:1024] or None,
            "browser": _s(browser, 64),
            "browser_version": _s(bver, 32),
            "os": _s(os_f, 64),
            "os_version": _s(os_v, 32),
            "device_type": device_type(ua, os_f, dev_f, str(rec.get("chm") or ""), is_bot),
            "device_brand": _s(brand, 64),
            "device_model": _s(model, 64),
            "is_bot": is_bot,
            "bot_name": _s(bot_name, 64),
            "bot_category": _s(bot_cat, 32),
            "bot_score": score,
            "referer": ref,
            "referer_host": ref_host,
            "accept_language": lang,
            "tls_protocol": _s(rec.get("tls"), 16),
            "http_version": _s(rec.get("proto"), 16),
            "blocked": blocked,
            "request_id": _s(rec.get("rid"), 32),
            "via": _s(rec.get("via"), 16),
            "rule": rule,
        }
        return row, counts

    def stream(self, rec: dict) -> Optional[dict]:
        ip = _valid_ip(rec.get("ip"))
        if ip is None:
            return None
        route = _s(rec.get("route"), 32) or "legacy"
        if route in ("mux", "blackhole"):
            return None
        g = self.geo_for(ip)
        return {
            "ts": _ts(rec),
            "route": route,
            "protocol": _s(rec.get("proto"), 8),
            "listen_port": int(_num(rec.get("port")) or 0) or None,
            "client_ip": ip,
            "country": g.get("country"),
            "asn": g.get("asn"),
            "as_org": _s(g.get("as_org"), 255),
            "status": int(_num(rec.get("st")) or 0),
            "bytes_in": int(_num(rec.get("bin")) or 0),
            "bytes_out": int(_num(rec.get("bout")) or 0),
            "session_time": _num(rec.get("dur")),
            "upstream_addr": _s(rec.get("up"), 255),
            "sni": _s(rec.get("sni"), 255),
        }
