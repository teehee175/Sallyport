"""Process environment (populated by systemd EnvironmentFile= per component).

Each component gets only the variables it needs:
  web.env        SALLYPORT_DB_URL, SALLYPORT_LOG_DB_URL, SALLYPORT_SECRET_KEY, SALLYPORT_WEB_BIND, SALLYPORT_WEB_PORT
  collector.env  SALLYPORT_DB_URL, SALLYPORT_LOG_DB_URL
  agent.env      SALLYPORT_DB_URL, SALLYPORT_LOG_DB_URL
  owner.env      SALLYPORT_OWNER_DB_URL, SALLYPORT_OWNER_LOG_DB_URL   (schema migrations only)
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional


def load_env_file(path: Path) -> Dict[str, str]:
    """Parse a systemd-style KEY=VALUE file (used by the CLI, which isn't started by systemd)."""
    out: Dict[str, str] = {}
    try:
        text = path.read_text()
    except (FileNotFoundError, PermissionError):
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def apply_env_file(path: Path, override: bool = False) -> None:
    for k, v in load_env_file(path).items():
        if override or k not in os.environ:
            os.environ[k] = v


@dataclass(frozen=True)
class Env:
    db_url: str
    log_db_url: str
    owner_db_url: Optional[str]
    owner_log_db_url: Optional[str]
    secret_key: Optional[str]
    web_bind: str
    web_port: int

    @classmethod
    def load(cls) -> "Env":
        db = os.environ.get("SALLYPORT_DB_URL", "")
        owner = os.environ.get("SALLYPORT_OWNER_DB_URL") or None
        return cls(
            db_url=db,
            log_db_url=os.environ.get("SALLYPORT_LOG_DB_URL") or db,
            owner_db_url=owner,
            owner_log_db_url=os.environ.get("SALLYPORT_OWNER_LOG_DB_URL") or owner,
            secret_key=os.environ.get("SALLYPORT_SECRET_KEY") or None,
            web_bind=os.environ.get("SALLYPORT_WEB_BIND", "127.0.0.1"),
            web_port=int(os.environ.get("SALLYPORT_WEB_PORT", "8099")),
        )
