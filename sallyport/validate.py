"""Input validation. Everything that ends up in nginx config passes through here.

The renderer also quotes and escapes every string, so these checks are defence in depth.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional, Union

IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ValidationError(ValueError):
    pass


_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^(\*\.)?({_LABEL}\.)*{_LABEL}$")
_HOSTNAME_RE = re.compile(rf"^({_LABEL}\.)*{_LABEL}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,47}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{0,63}$")
_SIZE_RE = re.compile(r"^\d{1,6}[kKmMgG]?$")
# nginx exposes cookies as $cookie_<name>, so only variable-safe characters.
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9_\-.]{1,128}$")
_URL_SAFE_RE = re.compile(r"^[A-Za-z0-9._~\-]{8,128}$")
_CC_RE = re.compile(r"^[A-Z]{2}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{1,63}$")

# Paths a location prefix may never shadow.
RESERVED_PATHS = ("/.well-known/acme-challenge/",)


def split_list(value: Union[str, Iterable[str], None]) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[\s,]+", value)
    else:
        parts = list(value)
    return [p.strip() for p in parts if p and p.strip()]


def name(value: str, what: str = "Name") -> str:
    value = (value or "").strip()
    if not _NAME_RE.match(value):
        raise ValidationError(f"{what} must be 1-64 chars: letters, digits, space, _ . -")
    return value


def slug(value: str, what: str = "Name") -> str:
    value = (value or "").strip().lower()
    if not _SLUG_RE.match(value):
        raise ValidationError(f"{what} must be lowercase letters, digits, _ or - (max 48)")
    return value


def username(value: str) -> str:
    value = (value or "").strip().lower()
    if not _USERNAME_RE.match(value):
        raise ValidationError("Username must be 2-64 chars: lowercase letters, digits, _ . -")
    return value


def domain(value: str, allow_wildcard: bool = True) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if not v:
        raise ValidationError("Empty domain")
    wildcard = v.startswith("*.")
    if wildcard and not allow_wildcard:
        raise ValidationError(f"Wildcards are not allowed here: {value}")
    core = v[2:] if wildcard else v
    try:
        core = core.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError(f"Invalid domain {value!r}: {exc}") from None
    v = ("*." if wildcard else "") + core
    if len(v) > 253 or not _DOMAIN_RE.match(v) or "." not in core:
        raise ValidationError(f"Invalid domain name: {value!r}")
    return v


def domains(value, allow_wildcard: bool = True) -> List[str]:
    out: List[str] = []
    for d in split_list(value):
        d = domain(d, allow_wildcard)
        if d not in out:
            out.append(d)
    return out


def hostname(value: str) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if not _HOSTNAME_RE.match(v):
        raise ValidationError(f"Invalid hostname: {value!r}")
    return v


def ip(value: str) -> IP:
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        raise ValidationError(f"Invalid IP address: {value!r}") from None


def cidr(value: str) -> str:
    v = (value or "").strip()
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise ValidationError(f"Invalid IP/CIDR: {value!r}") from None
    if net.num_addresses == 1:
        return str(net.network_address)
    return str(net)


def cidrs(value) -> List[str]:
    out: List[str] = []
    for c in split_list(value):
        c = cidr(c)
        if c not in out:
            out.append(c)
    return out


def connector_cidrs(value) -> List[str]:
    """Machines trusted to state the visitor's IP. Anything in these ranges can forge it, so keep them small."""
    out = cidrs(value)
    for c in out:
        net = ipaddress.ip_network(c, strict=False)
        if net.prefixlen < (16 if net.version == 4 else 48):
            raise ValidationError(f"{c} is too broad: everything in it could fake visitor IPs. "
                                  "List the connector's own address or a small subnet.")
    return out


def ip_in_cidrs(addr: str, nets: Iterable[str]) -> bool:
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for n in nets:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def upstream_address(value: str) -> str:
    """IPv4, IPv6 (stored without brackets) or a resolvable hostname."""
    v = (value or "").strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    return hostname(v)


def fmt_hostport(address: str, port: int) -> str:
    try:
        if isinstance(ipaddress.ip_address(address), ipaddress.IPv6Address):
            return f"[{address}]:{port}"
    except ValueError:
        pass
    return f"{address}:{port}"


def port(value, what: str = "Port") -> int:
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValidationError(f"{what} must be a number") from None
    if not 1 <= p <= 65535:
        raise ValidationError(f"{what} must be between 1 and 65535")
    return p


def int_range(value, lo: int, hi: int, what: str) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValidationError(f"{what} must be a number") from None
    if not lo <= n <= hi:
        raise ValidationError(f"{what} must be between {lo} and {hi}")
    return n


def size(value: Optional[str]) -> Optional[str]:
    v = (value or "").strip()
    if not v:
        return None
    if not _SIZE_RE.match(v):
        raise ValidationError("Size must look like 10m, 512k, 1g or 0")
    return v.lower()


def no_ctrl(value: str, what: str, max_len: int = 1024) -> str:
    if _CTRL_RE.search(value or ""):
        raise ValidationError(f"{what} contains control characters")
    if len(value) > max_len:
        raise ValidationError(f"{what} is too long (max {max_len})")
    return value


_CTRL_EXCEPT_WS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def text_block(value: str, what: str, max_len: int = 200_000) -> str:
    """Multi-line text (HTML pages, response bodies): newlines and tabs allowed, CR dropped."""
    value = (value or "").replace("\r", "")
    if _CTRL_EXCEPT_WS_RE.search(value):
        raise ValidationError(f"{what} contains control characters")
    if len(value) > max_len:
        raise ValidationError(f"{what} is too long (max {max_len})")
    return value


def location_path(value: str, match_type: str) -> str:
    v = (value or "").strip()
    if match_type in ("regex", "iregex"):
        if not v:
            raise ValidationError("Regex path is empty")
        no_ctrl(v, "Regex path", 512)
        if '"' in v:
            raise ValidationError('Regex path may not contain double quotes')
        try:
            re.compile(v)
        except re.error as exc:
            raise ValidationError(f"Invalid regex: {exc}") from None
        return v
    if not v.startswith("/"):
        raise ValidationError("Path must start with /")
    if re.search(r"[\s\"'{};\\$]", v):
        raise ValidationError("Path may not contain whitespace, quotes, braces, ; \\ or $")
    no_ctrl(v, "Path", 512)
    for reserved in RESERVED_PATHS:
        if v.startswith(reserved):
            raise ValidationError(f"{reserved} is reserved for ACME challenges")
    return v


def upstream_path(value: Optional[str]) -> Optional[str]:
    v = (value or "").strip()
    if not v:
        return None
    if not v.startswith("/") or re.search(r"[\s\"'{};\\]", v):
        raise ValidationError("Upstream path must start with / and contain no whitespace/quotes/braces")
    return v


def redirect_url(value: str) -> str:
    v = (value or "").strip()
    if not v:
        raise ValidationError("Redirect URL is required")
    if not (v.startswith("/") or re.match(r"^https?://", v)):
        raise ValidationError("Redirect must be a path or an http(s):// URL")
    if re.search(r"[\s\"'{};\\]", v):
        raise ValidationError("Redirect URL may not contain whitespace, quotes, braces, ; or \\")
    return v


def header_name(value: str) -> str:
    v = (value or "").strip()
    if not _HEADER_NAME_RE.match(v):
        raise ValidationError(f"Invalid header name: {value!r}")
    if v.lower() in {"host", "connection", "upgrade", "content-length", "transfer-encoding"}:
        raise ValidationError(f"Header {v} is managed automatically")
    return v


def headers(text: Optional[str]) -> dict:
    """Parse 'Name: value' lines."""
    out = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValidationError(f"Header line must be 'Name: value': {line!r}")
        k, v = line.split(":", 1)
        k = header_name(k)
        v = no_ctrl(v.strip(), f"Header {k}", 1024)
        out[k] = v
    return out


def country_codes(value) -> List[str]:
    out: List[str] = []
    for c in split_list(value):
        c = c.upper()
        if not _CC_RE.match(c):
            raise ValidationError(f"Invalid country code: {c!r} (use ISO 3166-1 alpha-2, e.g. AU)")
        if c not in out:
            out.append(c)
    return out


def cookie_name(value: str) -> str:
    v = (value or "").strip()
    if not _COOKIE_NAME_RE.match(v):
        raise ValidationError("Cookie name: letters, digits and _ only")
    return v


def cookie_value(value: str) -> str:
    v = (value or "").strip()
    if not _COOKIE_VALUE_RE.match(v):
        raise ValidationError("Cookie value: letters, digits, _ - . only")
    return v


def cookie_domain(value: Optional[str]) -> Optional[str]:
    v = (value or "").strip().lower()
    if not v:
        return None
    core = v[1:] if v.startswith(".") else v
    hostname(core)
    return v


def url_safe_secret(value: str, what: str = "Access key") -> str:
    v = (value or "").strip()
    if not _URL_SAFE_RE.match(v):
        raise ValidationError(f"{what} must be 8-128 chars of A-Z a-z 0-9 . _ ~ -")
    return v


def password(value: str) -> str:
    if len(value or "") < 12:
        raise ValidationError("Password must be at least 12 characters")
    if len(value) > 256:
        raise ValidationError("Password is too long")
    return value
