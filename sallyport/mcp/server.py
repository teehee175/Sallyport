"""Entry point: `python -m sallyport.mcp` (run as root, e.g. over SSH from Claude Desktop)."""
from __future__ import annotations

import logging
import os
import sys
from typing import Any, Dict

from .. import __version__
from .protocol import tool

INSTRUCTIONS = """Sallyport is the nginx edge reverse proxy on this host. It owns nginx.conf and /etc/nginx/sallyport/
(regenerated on every apply), stores enriched access logs in PostgreSQL, and has its own bans, exploit shield,
probe shield, geo and bot blocking. Make changes through these tools (database + agent), never by editing nginx
files. Bans load immediately; host, exploit-rule and most setting changes need config_preview then config_apply.
Good starting points: security_report, traffic_overview, shield_gaps, ban_candidates, host_security_review.
Cloudflare and a FortiGate sit in front; never ban Cloudflare ranges. Keep internal hostnames and addresses out of
anything sent to third parties (AbuseIPDB reports)."""


def _setup() -> None:
    logging.basicConfig(level=os.environ.get("SALLYPORT_LOG_LEVEL", "WARNING"), stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    if os.geteuid() != 0:
        sys.stderr.write("sallyport-mcp must run as root (it uses the owner database role and the agent socket)\n")
        sys.exit(1)
    from ..cli import _load_env

    _load_env()


def _audit_hook(t: Any, args: Dict[str, Any], ok: bool, text: str) -> None:
    if t.annotations.get("readOnlyHint"):
        return
    from .common import audit

    audit(f"mcp.{t.name}"[:64], "", {"args": {k: str(v)[:500] for k, v in args.items()}, "ok": ok,
                                      "result": text[:500]})


@tool("MCP info")
def mcp_info() -> Dict[str, Any]:
    """Server version, which integrations are configured (FortiGate, Cloudflare, AbuseIPDB, NVD key),
    whether shell access is enabled, and the tool list."""
    from . import config, edge
    from .protocol import TOOLS

    return {"sallyport_version": __version__, "python": sys.version.split()[0], "config_file": str(config.MCP_ENV_FILE),
            "integrations": edge.configured(), "shell_enabled": config.flag("SALLYPORT_MCP_ALLOW_SHELL"),
            "max_rows": config.max_rows(), "tools": sorted(TOOLS)}


def main() -> None:
    _setup()
    from . import defense, edge, hostops, routing, traffic  # noqa: F401  (registers tools)
    from .protocol import Server

    Server("sallyport", __version__, INSTRUCTIONS, on_call=_audit_hook).serve()


if __name__ == "__main__":
    main()
