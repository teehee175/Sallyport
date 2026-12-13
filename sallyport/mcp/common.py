"""Shared helpers: database access, time ranges, audit, subprocess."""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Union

from sqlalchemy import text

from .. import db
from ..db.models import AuditLog, utcnow
from . import config
from .protocol import ToolError

_SPAN = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.I)
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def since_ts(value: Optional[str], default: str = "24h") -> dt.datetime:
    """'15m', '24h', '7d', '2w' or an ISO timestamp (UTC if no zone)."""
    value = (value or default).strip()
    m = _SPAN.match(value)
    if m:
        return utcnow() - dt.timedelta(**{_UNITS[m.group(2).lower()]: int(m.group(1))})
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ToolError(f"Bad time '{value}': use 15m, 24h, 7d or an ISO timestamp") from None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def limit(n: Optional[int], default: int = 50) -> int:
    return max(1, min(int(n or default), config.max_rows()))


def rows(sql: str, params: Optional[Dict[str, Any]] = None, kind: str = "log") -> List[Dict[str, Any]]:
    with db.scope(kind) as s:
        return [dict(r._mapping) for r in s.execute(text(sql), params or {})]


def one(sql: str, params: Optional[Dict[str, Any]] = None, kind: str = "log") -> Dict[str, Any]:
    r = rows(sql, params, kind)
    return r[0] if r else {}


def audit(action: str, target: str = "", detail: Optional[Dict[str, Any]] = None) -> None:
    with db.scope() as s:
        s.add(AuditLog(username=config.AUDIT_USER, ip="mcp", action=action[:64], target=(target or "")[:128],
                       detail=detail or {}))


def ip_or_net(value: str) -> Union[ipaddress.IPv4Network, ipaddress.IPv6Network]:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ToolError(f"Not an IP address or CIDR: {value}") from None


def ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ToolError(f"Not an IP address: {value}") from None


def run(cmd: Union[str, Sequence[str]], timeout: int = 60, input_text: Optional[str] = None) -> Dict[str, Any]:
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout,
                           input=input_text)
        return {"rc": p.returncode, "stdout": p.stdout[-200_000:], "stderr": p.stderr[-20_000:]}
    except subprocess.TimeoutExpired as exc:
        return {"rc": -1, "stdout": (exc.stdout or "")[-50_000:] if isinstance(exc.stdout, str) else "",
                "stderr": f"timed out after {timeout}s"}
    except FileNotFoundError as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc)}
