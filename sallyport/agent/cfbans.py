"""Mirror active Sallyport bans to Cloudflare account IP Access Rules."""
from __future__ import annotations

import ipaddress
import logging
import threading
from typing import Any, Dict, List, Optional, Tuple

import requests
from sqlalchemy import or_, select

from .. import db, paths
from .. import settings as settings_mod
from ..db.models import Ban, utcnow
from ..env import load_env_file

log = logging.getLogger("sallyport.agent.cfbans")
API = "https://api.cloudflare.com/client/v4"
NOTE_PREFIX = "Sallyport ban: "
TIMEOUT = 20
PAGE_SIZE = 500
MAX_CHANGES_PER_RUN = 200

_lock = threading.Lock()
_kick = threading.Event()


def _creds() -> Optional[Tuple[Dict[str, str], str]]:
    env = load_env_file(paths.ETC_DIR / "mcp.env")
    tok, acct = env.get("CLOUDFLARE_API_TOKEN", ""), env.get("CLOUDFLARE_ACCOUNT_ID", "")
    if not tok or not acct:
        return None
    return {"Authorization": f"Bearer {tok}"}, f"{API}/accounts/{acct}/firewall/access_rules/rules"


def cf_config(cidr: str) -> Optional[Dict[str, str]]:
    """Cloudflare rule target for a ban, or None if Cloudflare can't express it or it isn't public."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    if not net.network_address.is_global:
        return None
    if net.num_addresses == 1:
        return {"target": "ip6" if net.version == 6 else "ip", "value": str(net.network_address)}
    if (net.version == 4 and net.prefixlen in (16, 24)) or (net.version == 6 and net.prefixlen in (32, 48, 64)):
        return {"target": "ip_range", "value": str(net)}
    return None


def _norm(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False)) if "/" in value else str(ipaddress.ip_address(value))
    except ValueError:
        return value


def _cloudflare_nets() -> List[Any]:
    """Cloudflare's own published ranges, which are never blocked."""
    try:
        res = requests.get(f"{API}/ips", timeout=TIMEOUT).json().get("result") or {}
        return [ipaddress.ip_network(c) for c in (res.get("ipv4_cidrs") or []) + (res.get("ipv6_cidrs") or [])]
    except (requests.RequestException, ValueError) as exc:
        log.warning("could not load Cloudflare ranges: %s", exc)
        return []


def _list_rules(h: Dict[str, str], url: str) -> List[Dict[str, Any]]:
    out, page = [], 1
    while True:
        r = requests.get(url, headers=h, timeout=TIMEOUT,
                         params={"per_page": PAGE_SIZE, "page": page})
        data = r.json()
        if not data.get("success"):
            raise RuntimeError(f"list failed: {data.get('errors')}")
        out += data.get("result") or []
        info = data.get("result_info") or {}
        if page >= int(info.get("total_pages") or 1):
            return out
        page += 1


def _overlaps(cidr: str, exempt: List[Any]) -> bool:
    net = ipaddress.ip_network(cidr, strict=False)
    return any(net.version == e.version and net.overlaps(e) for e in exempt)


def _desired(limit: int) -> Dict[str, Tuple[Dict[str, str], str]]:
    now = utcnow()
    want: Dict[str, Tuple[Dict[str, str], str]] = {}
    with db.scope() as s:
        exempt = _cloudflare_nets()
        for c in settings_mod.get(s, "autoban.exempt_cidrs") or []:
            try:
                exempt.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                continue
        rows = s.execute(select(Ban).where(or_(Ban.expires_at.is_(None), Ban.expires_at > now))
                         .order_by(Ban.created_at.desc())).scalars()
        for b in rows:
            cfg = cf_config(b.cidr)
            if cfg is None or cfg["value"] in want or _overlaps(b.cidr, exempt):
                continue
            until = b.expires_at.strftime("%Y-%m-%d") if b.expires_at else "permanent"
            want[cfg["value"]] = (cfg, f"{NOTE_PREFIX}{b.reason or b.source} (until {until})"[:500])
            if len(want) >= limit:
                break
    return want


def reconcile() -> Dict[str, Any]:
    """Create rules for active bans and remove Sallyport-made rules whose ban has ended."""
    with db.scope() as s:
        enabled = bool(settings_mod.get(s, "bans.cloudflare_sync"))
        limit = int(settings_mod.get(s, "bans.cloudflare_max") or 1000)
    creds = _creds()
    if creds is None:
        return {"ok": False, "skipped": "Cloudflare token or account id missing in mcp.env"}
    h, url = creds
    with _lock:
        rules = _list_rules(h, url)
        managed = {_norm(r["configuration"]["value"]): r for r in rules
                   if str(r.get("notes") or "").startswith(NOTE_PREFIX)}
        others = {_norm(r["configuration"]["value"]) for r in rules} - set(managed)
        want = _desired(limit) if enabled else {}
        added, removed, errors = [], [], []
        for value, rule in managed.items():
            if value in want or len(added) + len(removed) >= MAX_CHANGES_PER_RUN:
                continue
            r = requests.delete(f"{url}/{rule['id']}", headers=h, timeout=TIMEOUT)
            (removed if r.ok or r.status_code == 404 else errors).append(value)
        for value, (cfg, note) in want.items():
            if value in managed or value in others or len(added) + len(removed) >= MAX_CHANGES_PER_RUN:
                continue
            r = requests.post(url, headers=h, timeout=TIMEOUT,
                              json={"mode": "block", "configuration": cfg, "notes": note})
            body = r.json() if r.content else {}
            if body.get("success") or "duplicate" in str(body.get("errors")).lower():
                added.append(value)
            else:
                errors.append(f"{value}: {body.get('errors') or r.status_code}")
    if added or removed or errors:
        log.info("cloudflare bans: +%d -%d errors=%s", len(added), len(removed), errors[:5])
    return {"ok": not errors, "added": added, "removed": removed, "errors": errors,
            "managed": len(managed) + len(added) - len(removed)}


def kick() -> None:
    """Ask the worker to reconcile soon."""
    _kick.set()


def worker(stop: threading.Event, every: float = 300.0) -> None:
    """Reconcile on kick (after a ban sync) and every few minutes for expiries."""
    stop.wait(30)
    while not stop.is_set():
        _kick.wait(every)
        _kick.clear()
        if stop.is_set():
            return
        try:
            reconcile()
        except (requests.RequestException, RuntimeError, ValueError) as exc:
            log.warning("cloudflare ban sync failed: %s", exc)
        stop.wait(2)
