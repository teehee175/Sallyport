"""MCP settings: defaults here, overrides and API keys in /etc/sallyport/mcp.env (root-only)."""
from __future__ import annotations

import os
from typing import Optional

from .. import paths
from ..env import load_env_file

MCP_ENV_FILE = paths.ETC_DIR / "mcp.env"
AUDIT_USER = "mcp"

DEFAULTS = {
    "SALLYPORT_MCP_MAX_ROWS": "500",
    "SALLYPORT_MCP_ALLOW_SHELL": "1",
    "SALLYPORT_MCP_SHELL_TIMEOUT": "120",
    "SALLYPORT_MCP_ABUSEIPDB_MAX_AGE_DAYS": "90",
    "ABUSEIPDB_API_KEY": "",
    "NVD_API_KEY": "",
    "FORTIGATE_URL": "",
    "FORTIGATE_API_TOKEN": "",
    "FORTIGATE_VDOM": "root",
    "FORTIGATE_ADDRGRP": "SALLYPORT-BLOCK",
    "FORTIGATE_ADDRESS_PREFIX": "sp-ban-",
    "FORTIGATE_VERIFY_TLS": "0",
    "FORTIGATE_LOG_SOURCE": "memory",
    "CLOUDFLARE_API_TOKEN": "",
    "CLOUDFLARE_ACCOUNT_ID": "",
    "CLOUDFLARE_ZONE_ID": "",
}

_file = load_env_file(MCP_ENV_FILE)


def get(key: str) -> str:
    return os.environ.get(key) or _file.get(key) or DEFAULTS.get(key, "")


def flag(key: str) -> bool:
    return get(key).strip().lower() in ("1", "true", "yes", "on")


def num(key: str) -> int:
    try:
        return int(get(key))
    except ValueError:
        return int(DEFAULTS[key])


def secret(key: str) -> Optional[str]:
    return get(key) or None


def max_rows() -> int:
    return num("SALLYPORT_MCP_MAX_ROWS")
