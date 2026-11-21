"""IP geolocation from the free DB-IP Lite databases (CC BY 4.0, no API key).

https://db-ip.com/db/lite.php

* country lite -> nginx geo-blocking (per-country IPv4 ranges, optional IPv6 CIDRs)
* city lite    -> analytics (country/region/city/lat/lon)
* asn lite     -> analytics and bot scoring (datacenter detection)

Lookups are local (memory-mapped MMDB), so no visitor data goes to a third party.
"""
from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import json
import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Callable, Dict, List

from . import paths

log = logging.getLogger("sallyport.geo")

SOURCES = {
    "country": "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz",
    "country_csv": "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
    "city": "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz",
    "asn": "https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz",
}
ATTRIBUTION = 'IP geolocation by <a href="https://db-ip.com" rel="noopener">DB-IP</a> (CC BY 4.0)'


def db_path(kind: str) -> Path:
    if kind == "country_csv":
        return paths.GEO_DIR / "dbip-country-lite.csv.gz"
    return paths.GEO_DIR / f"dbip-{kind}-lite.mmdb"


def cc_dir() -> Path:
    return paths.GEO_DIR / "cc"


def meta() -> dict:
    try:
        return json.loads((paths.GEO_DIR / "meta.json").read_text())
    except (FileNotFoundError, ValueError):
        return {}


def available() -> bool:
    d = cc_dir()
    return d.is_dir() and any(d.iterdir())


def _read_lines(p: Path) -> List[str]:
    try:
        return [ln.strip() for ln in p.read_text().splitlines() if ln.strip()]
    except FileNotFoundError:
        return []


def country_v4_ranges(cc: str) -> List[str]:
    """IPv4 ranges ('a.b.c.d-e.f.g.h') for nginx `geo { ranges; }`."""
    return _read_lines(cc_dir() / f"{cc.upper()}.v4")


def country_v6_cidrs(cc: str) -> List[str]:
    return _read_lines(cc_dir() / f"{cc.upper()}.v6")


def has_v6() -> bool:
    return (cc_dir() / ".v6").exists()


def _months(now: dt.date) -> List[str]:
    first = now.replace(day=1)
    prev = (first - dt.timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), prev.strftime("%Y-%m")]


def _download(url: str, dest: Path, log_fn: Callable[[str], None], keep_gzip: bool = False) -> bool:
    import requests

    log_fn(f"GET {url}")
    with requests.get(url, stream=True, timeout=60, headers={"User-Agent": "sallyport geo-updater"}) as r:
        if r.status_code != 200:
            log_fn(f"  -> HTTP {r.status_code}")
            return False
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as gz_tmp:
            for chunk in r.iter_content(1 << 20):
                gz_tmp.write(chunk)
            gz_name = gz_tmp.name
    if keep_gzip:
        with gzip.open(gz_name, "rt") as fh:  # validate
            fh.readline()
        os.chmod(gz_name, 0o644)
        os.replace(gz_name, dest)
        log_fn(f"  -> saved {dest} ({dest.stat().st_size // 1024} KiB)")
        return True
    try:
        with gzip.open(gz_name, "rb") as src, tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as out:
            shutil.copyfileobj(src, out)
            out_name = out.name
        import maxminddb

        maxminddb.open_database(out_name).close()  # validate before swapping in
        os.chmod(out_name, 0o644)
        os.replace(out_name, dest)
    finally:
        try:
            os.unlink(gz_name)
        except FileNotFoundError:
            pass
    log_fn(f"  -> saved {dest} ({dest.stat().st_size // 1024} KiB)")
    return True


def build_country_lists(log_fn: Callable[[str], None] = log.info, ipv6: bool = False) -> int:
    """Split the country CSV into merged per-country IPv4 ranges for nginx `geo`.

    IPv6 CIDRs are optional because they are far more numerous."""
    import csv

    v4: Dict[str, List] = {}
    v6: Dict[str, List] = {}
    with gzip.open(db_path("country_csv"), "rt") as fh:
        for row in csv.reader(fh):
            if len(row) < 3 or row[2] in ("ZZ", ""):
                continue
            start, end, cc = row[0], row[1], row[2]
            if ":" in start:
                if ipv6:
                    v6.setdefault(cc, []).append((start, end))
            else:
                v4.setdefault(cc, []).append(
                    (int(ipaddress.IPv4Address(start)), int(ipaddress.IPv4Address(end)))
                )
    tmp = Path(tempfile.mkdtemp(dir=paths.GEO_DIR, prefix=".cc-"))
    total = 0
    for cc, ranges in v4.items():
        ranges.sort()
        merged: List[List[int]] = []
        for a, b in ranges:
            if merged and a <= merged[-1][1] + 1:
                merged[-1][1] = max(b, merged[-1][1])
            else:
                merged.append([a, b])
        total += len(merged)
        (tmp / f"{cc}.v4").write_text(
            "".join(f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}\n" for a, b in merged)
        )
    for cc, ranges in v6.items():
        nets = []
        for a, b in ranges:
            nets.extend(ipaddress.summarize_address_range(ipaddress.IPv6Address(a), ipaddress.IPv6Address(b)))
        nets = list(ipaddress.collapse_addresses(nets))
        total += len(nets)
        (tmp / f"{cc}.v6").write_text("".join(f"{n}\n" for n in nets))
    if ipv6:
        (tmp / ".v6").write_text("1\n")
    os.chmod(tmp, 0o755)
    for f in tmp.iterdir():
        os.chmod(f, 0o644)
    old = cc_dir()
    if old.exists():
        trash = paths.GEO_DIR / ".cc-old"
        shutil.rmtree(trash, ignore_errors=True)
        os.replace(old, trash)
        shutil.rmtree(trash, ignore_errors=True)
    os.replace(tmp, old)
    log_fn(f"built geo lists for {len(v4)} countries ({total} entries, ipv6={'on' if ipv6 else 'off'})")
    return total


def update(city: bool = True, ipv6: bool = False, log_fn: Callable[[str], None] = log.info) -> dict:
    paths.GEO_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.GEO_DIR, 0o755)
    kinds = ["country_csv", "country", "asn"] + (["city"] if city else [])
    got = {}
    for kind in kinds:
        for month in _months(dt.date.today()):
            try:
                if _download(SOURCES[kind].format(month=month), db_path(kind), log_fn,
                             keep_gzip=(kind == "country_csv")):
                    got[kind] = month
                    break
            except Exception as exc:  # network errors, corrupt downloads
                log_fn(f"  -> {kind} {month} failed: {exc}")
    if not city and db_path("city").exists():
        db_path("city").unlink()
    if db_path("country_csv").exists() and ("country_csv" in got or not available() or has_v6() != ipv6):
        build_country_lists(log_fn, ipv6=ipv6)
    m = meta()
    m.update({k: {"month": v, "updated_at": dt.datetime.now(dt.timezone.utc).isoformat()} for k, v in got.items()})
    (paths.GEO_DIR / "meta.json").write_text(json.dumps(m, indent=2))
    os.chmod(paths.GEO_DIR / "meta.json", 0o644)
    return m


def needs_update(max_age_days: int = 32) -> bool:
    m = meta().get("country_csv")
    if not m or not db_path("country_csv").exists():
        return True
    try:
        ts = dt.datetime.fromisoformat(m["updated_at"])
    except (KeyError, ValueError):
        return True
    return dt.datetime.now(dt.timezone.utc) - ts > dt.timedelta(days=max_age_days)


# Lookups, used by the collector and web


class GeoLookup:
    """Thread-safe reader wrapper; re-opens databases when the files change."""

    def __init__(self) -> None:
        self._readers: Dict[str, object] = {}
        self._mtimes: Dict[str, float] = {}

    def _reader(self, kind: str):
        import maxminddb

        p = db_path(kind)
        try:
            mtime = p.stat().st_mtime
        except FileNotFoundError:
            return None
        if self._mtimes.get(kind) != mtime:
            old = self._readers.get(kind)
            self._readers[kind] = maxminddb.open_database(str(p), maxminddb.MODE_MMAP)
            self._mtimes[kind] = mtime
            if old is not None:
                try:
                    old.close()  # type: ignore[attr-defined]
                except Exception:
                    pass
        return self._readers.get(kind)

    def lookup(self, ip: str) -> dict:
        out: dict = {}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return out
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            out["country"] = None
            return out
        city = self._reader("city")
        rec = None
        if city is not None:
            rec = city.get(ip)  # type: ignore[attr-defined]
        if rec is None:
            country = self._reader("country")
            rec = country.get(ip) if country is not None else None  # type: ignore[attr-defined]
        if rec:
            out["country"] = (rec.get("country") or {}).get("iso_code")
            subs = rec.get("subdivisions") or []
            if subs:
                out["region"] = (subs[0].get("names") or {}).get("en")
            out["city"] = ((rec.get("city") or {}).get("names") or {}).get("en")
            loc = rec.get("location") or {}
            out["latitude"] = loc.get("latitude")
            out["longitude"] = loc.get("longitude")
        asn = self._reader("asn")
        if asn is not None:
            a = asn.get(ip)  # type: ignore[attr-defined]
            if a:
                out["asn"] = a.get("autonomous_system_number")
                out["as_org"] = a.get("autonomous_system_organization")
        return out
