"""Client for the root agent's unix socket (used by web, collector and CLI)."""
from __future__ import annotations

import json
import socket
from typing import Any, Optional

from .. import paths


class AgentError(Exception):
    pass


class AgentUnavailable(AgentError):
    pass


def call(cmd: str, args: Optional[dict] = None, user: Optional[str] = None, timeout: float = 180) -> Any:
    payload = json.dumps({"cmd": cmd, "args": args or {}, "user": user}).encode() + b"\n"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect(str(paths.AGENT_SOCKET))
        except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
            raise AgentUnavailable(f"Sallyport agent is not reachable at {paths.AGENT_SOCKET}: {exc}") from None
        sock.sendall(payload)
        buf = bytearray()
        while not buf.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        raise AgentError(f"agent did not answer '{cmd}' within {timeout:.0f}s") from None
    finally:
        sock.close()
    if not buf:
        raise AgentError("agent closed the connection without answering")
    resp = json.loads(buf.decode())
    if not resp.get("ok"):
        raise AgentError(resp.get("error") or "agent error")
    return resp.get("result")
