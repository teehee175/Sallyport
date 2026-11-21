"""Unmanaged ("legacy") nginx files in conf.d/ and stream.d/, which Sallyport keeps including.

Parsed read-only so the UI can show them, flag conflicts with managed config, toggle and import them.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .. import paths
from . import system

DISABLED_SUFFIX = ".sp-disabled"
# Also recognise the common hand-made convention "foo.conf.disabled".
DISABLED_SUFFIXES = (DISABLED_SUFFIX, ".disabled")
_NAME_RE = re.compile(r"^[A-Za-z0-9._\-]+$")


def _dirs() -> Dict[str, Path]:
    return {"http": paths.NGINX_DIR / "conf.d", "stream": paths.NGINX_DIR / "stream.d"}


def _parse_listen(args: List[str]) -> dict:
    spec = args[0] if args else ""
    addr, port = "", None
    if spec.isdigit():
        port = int(spec)
    elif spec.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", spec)
        if m:
            addr, port = m.group(1), int(m.group(2) or 80)
    elif spec.startswith("unix:"):
        addr = spec
    else:
        a, _, p = spec.rpartition(":")
        if p.isdigit():
            addr, port = a, int(p)
        else:
            addr, port = spec, 80
    return {
        "spec": " ".join(args),
        "addr": addr,
        "port": port,
        "proto": "udp" if "udp" in args else "tcp",
        "ssl": "ssl" in args,
        "default": "default_server" in args,
    }


def _walk_locations(block: List[dict], out: List[dict], prefix: str = "") -> None:
    for d in block:
        if d.get("directive") == "location":
            loc = {"path": " ".join(d.get("args", [])), "proxy_pass": None, "directives": []}
            for inner in d.get("block", []) or []:
                name = inner.get("directive")
                if name == "proxy_pass":
                    loc["proxy_pass"] = " ".join(inner.get("args", []))
                if name != "location":
                    loc["directives"].append(name)
            out.append(loc)
            _walk_locations(d.get("block", []) or [], out)


def parse_file(path: Path, context: str) -> dict:
    import crossplane

    info: dict = {"servers": [], "upstreams": {}, "error": None, "other": []}
    try:
        payload = crossplane.parse(str(path), single=True, check_ctx=False, check_args=False,
                                   comments=False, strict=False)
    except Exception as exc:
        info["error"] = str(exc)
        return info
    if payload.get("errors"):
        info["error"] = "; ".join(e.get("error", "") for e in payload["errors"])
    configs = payload.get("config") or []
    parsed = configs[0].get("parsed", []) if configs else []
    for d in parsed:
        name = d.get("directive")
        if name == "server":
            srv = {"listen": [], "server_name": [], "ssl_certificate": None, "ssl_certificate_key": None,
                   "proxy_pass": None, "locations": [], "includes": [], "directives": []}
            for inner in d.get("block", []) or []:
                n = inner.get("directive")
                args = inner.get("args", [])
                if n == "listen":
                    srv["listen"].append(_parse_listen(args))
                elif n == "server_name":
                    srv["server_name"] += args
                elif n in ("ssl_certificate", "ssl_certificate_key", "proxy_pass"):
                    srv[n] = " ".join(args)
                elif n == "include":
                    srv["includes"].append(" ".join(args))
                elif n != "location":
                    srv["directives"].append(n)
            _walk_locations(d.get("block", []) or [], srv["locations"])
            info["servers"].append(srv)
        elif name == "upstream":
            members = [" ".join(i.get("args", [])) for i in d.get("block", []) or [] if i.get("directive") == "server"]
            info["upstreams"][" ".join(d.get("args", []))] = members
        else:
            info["other"].append(name)
    return info


def scan() -> List[dict]:
    out = []
    for context, d in _dirs().items():
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if not p.is_file():
                continue
            if p.name.endswith(".conf"):
                enabled = True
                base = p.name
            else:
                suffix = next((x for x in DISABLED_SUFFIXES if p.name.endswith(".conf" + x)), None)
                if suffix is None:
                    continue
                enabled = False
                base = p.name[: -len(suffix)]
            entry = {"context": context, "name": base, "path": str(p), "enabled": enabled,
                     "size": p.stat().st_size, "mtime": p.stat().st_mtime}
            entry.update(parse_file(p, context))
            out.append(entry)
    return out


def listen_conflicts(entries: List[dict], mux: bool, stream_ports: Set[Tuple[int, str]],
                     admin_port: int) -> List[str]:
    """Legacy listeners that collide with what the managed config needs."""
    problems = []
    for e in entries:
        if not e["enabled"]:
            continue
        for srv in e["servers"]:
            for l in srv["listen"]:
                port = l.get("port")
                if port is None:
                    continue
                if e["context"] == "http" and mux and port == 443:
                    problems.append(f"{e['name']}: listens on :443 directly, which conflicts with the SNI "
                                    f"multiplexer; import or disable it first")
                if e["context"] == "stream" and (port, l["proto"]) in stream_ports:
                    problems.append(f"{e['name']}: already listens on {l['proto']}/{port}")
                if port == admin_port:
                    problems.append(f"{e['name']}: listens on the admin port {port}")
                if e["context"] == "stream" and port in (80, 443):
                    problems.append(f"{e['name']}: stream server on :{port} conflicts with http")
    return sorted(set(problems))


def server_names(entries: List[dict]) -> Dict[str, str]:
    out = {}
    for e in entries:
        if e["enabled"] and e["context"] == "http":
            for srv in e["servers"]:
                for n in srv["server_name"]:
                    out[n.lower()] = e["name"]
    return out


def toggle(name: str, context: str, enable: bool) -> str:
    if context not in ("http", "stream") or not _NAME_RE.match(name or "") or not name.endswith(".conf"):
        raise ValueError("invalid legacy file name")
    d = _dirs()[context]
    on = d / name
    off = next((d / (name + x) for x in DISABLED_SUFFIXES if (d / (name + x)).exists()), d / (name + DISABLED_SUFFIX))
    src, dst = (off, on) if enable else (on, d / (name + DISABLED_SUFFIX))
    if not src.exists():
        raise ValueError(f"{src} does not exist")
    if dst.exists():
        raise ValueError(f"{dst} already exists")
    os.replace(src, dst)
    t = system.nginx_test()
    if not t.ok:
        os.replace(dst, src)
        raise ValueError(f"nginx -t failed after {'enabling' if enable else 'disabling'} {name}; reverted:\n{t.out}")
    if (paths.NGINX_DIR / paths.MANAGED_NAME).exists() or system.nginx_active():
        r = system.nginx_reload()
        if not r.ok:
            os.replace(dst, src)
            system.nginx_reload()
            raise ValueError(f"reload failed; reverted:\n{r.out}")
    return f"{name} {'enabled' if enable else 'disabled'}"


def read_text(name: str, context: str) -> Optional[str]:
    if context not in ("http", "stream") or not _NAME_RE.match(name or ""):
        return None
    d = _dirs()[context]
    for p in [d / name] + [d / (name + x) for x in DISABLED_SUFFIXES]:
        if p.is_file():
            return p.read_text(errors="replace")
    return None
