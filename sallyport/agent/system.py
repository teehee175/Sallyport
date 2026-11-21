"""Host integration: nginx control, SELinux, firewalld, listening ports. Root agent only."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .. import paths

log = logging.getLogger("sallyport.agent.system")


@dataclass
class Result:
    ok: bool
    out: str

    def __bool__(self) -> bool:
        return self.ok


def run(cmd: List[str], timeout: int = 60, env: Optional[Dict[str, str]] = None,
        input: Optional[str] = None) -> Result:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env, input=input,
        )
    except FileNotFoundError:
        return Result(False, f"command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return Result(False, f"timed out after {timeout}s: {' '.join(cmd)}")
    return Result(p.returncode == 0, (p.stdout + p.stderr).strip())


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def nginx_test(conf: Optional[Path] = None) -> Result:
    cmd = [paths.NGINX_BIN, "-t", "-q"]
    if conf:
        cmd += ["-c", str(conf)]
    r = run(cmd, timeout=60)
    if not r.ok and not r.out:
        r = Result(False, "nginx -t failed without output")
    return r


def nginx_active() -> bool:
    return run(["systemctl", "is-active", "--quiet", "nginx"]).ok


class ErrorLogWatch:
    """Capture [emerg]/[alert] lines nginx writes to error.log after a reload."""

    def __init__(self, path: Path = paths.NGINX_ERROR_LOG):
        self.path = path
        try:
            self.offset = path.stat().st_size
        except FileNotFoundError:
            self.offset = 0

    def problems(self) -> List[str]:
        try:
            with open(self.path, "r", errors="replace") as fh:
                fh.seek(self.offset)
                lines = fh.read().splitlines()
        except FileNotFoundError:
            return []
        return [ln for ln in lines if "[emerg]" in ln or "[alert]" in ln]


def nginx_reload(restart: bool = False) -> Result:
    """Reload (or restart) nginx and confirm the new configuration took effect."""
    watch = ErrorLogWatch()
    if not nginx_active():
        r = run(["systemctl", "start", "nginx"], timeout=60)
        verb = "start"
    elif restart:
        r = run(["systemctl", "restart", "nginx"], timeout=60)
        verb = "restart"
    else:
        r = run(["systemctl", "reload", "nginx"], timeout=60)
        verb = "reload"
    if not r.ok:
        return Result(False, f"nginx {verb} failed: {r.out}")
    # Reload is asynchronous: the master re-reads config and may fail to bind.
    time.sleep(1.5)
    problems = watch.problems()
    if problems:
        return Result(False, f"nginx {verb} reported errors:\n" + "\n".join(problems[-10:]))
    if not nginx_active():
        return Result(False, f"nginx is not running after {verb}")
    return Result(True, f"nginx {verb} ok")


def nginx_version() -> str:
    r = run([paths.NGINX_BIN, "-v"])
    return r.out.replace("nginx version: ", "")


@dataclass
class Listener:
    proto: str
    addr: str
    port: int
    procs: Tuple[str, ...]


_SS_USERS = re.compile(r'\(\("([^"]+)"')


def listeners() -> List[Listener]:
    out: List[Listener] = []
    for proto, flag in (("tcp", "-Htlnp"), ("udp", "-Hulnp")):
        r = run(["ss", flag])
        if not r.ok:
            continue
        for line in r.out.splitlines():
            cols = line.split()
            if len(cols) < 5:
                continue
            local = cols[3]
            addr, _, port = local.rpartition(":")
            try:
                p = int(port)
            except ValueError:
                continue
            procs = tuple(sorted(set(_SS_USERS.findall(line)) | set(re.findall(r'"([^"]+)",pid', line))))
            out.append(Listener(proto, addr.strip("[]"), p, procs))
    return out


def port_conflicts(wanted: Iterable[Tuple[int, str]]) -> List[str]:
    """Ports nginx needs that some other process already holds."""
    wanted = set(wanted)
    problems = []
    for l in listeners():
        if (l.port, l.proto) in wanted and l.procs and "nginx" not in l.procs:
            problems.append(f"{l.proto}/{l.port} is already in use by {', '.join(l.procs)} ({l.addr})")
    return sorted(set(problems))


def selinux_mode() -> str:
    r = run(["getenforce"])
    return r.out.strip() if r.ok else "Disabled"


def selinux_enabled() -> bool:
    return selinux_mode() in ("Enforcing", "Permissive")


_port_cache: Dict[str, object] = {}


def _selinux_port_types() -> Dict[Tuple[str, int], str]:
    """Map (proto, port) to SELinux type; ranges are kept in _port_cache. Cached for 60s."""
    now = time.time()
    if _port_cache.get("ts") and now - float(_port_cache["ts"]) < 60:  # type: ignore[arg-type]
        return _port_cache["map"]  # type: ignore[return-value]
    mapping: Dict[Tuple[str, int], str] = {}
    ranges: List[Tuple[str, int, int, str]] = []
    r = run(["semanage", "port", "-l", "-n"], timeout=120)
    if r.ok:
        for line in r.out.splitlines():
            parts = line.split(None, 2)
            if len(parts) < 3 or parts[1] not in ("tcp", "udp"):
                continue
            typ, proto, plist = parts
            for item in plist.split(","):
                item = item.strip()
                if "-" in item:
                    lo, hi = item.split("-", 1)
                    ranges.append((proto, int(lo), int(hi), typ))
                elif item.isdigit():
                    mapping.setdefault((proto, int(item)), typ)
    _port_cache.update(ts=now, map=mapping, ranges=ranges)
    return mapping


def selinux_port_type(port: int, proto: str) -> Optional[str]:
    mapping = _selinux_port_types()
    if (proto, port) in mapping:
        return mapping[(proto, port)]
    best = None
    for p, lo, hi, typ in _port_cache.get("ranges", []):  # type: ignore[union-attr]
        if p == proto and lo <= port <= hi:
            # Prefer the narrowest range (local customisations are usually narrow).
            if best is None or (hi - lo) < best[0]:
                best = (hi - lo, typ)
    return best[1] if best else None


def ensure_http_ports(ports: Iterable[Tuple[int, str]]) -> Tuple[List[str], List[str]]:
    """Make sure nginx (httpd_t) may bind every port. Returns (changes, errors)."""
    changes: List[str] = []
    errors: List[str] = []
    if not selinux_enabled():
        return changes, errors
    for port, proto in sorted(set(ports)):
        typ = selinux_port_type(port, proto)
        if typ == "http_port_t":
            continue
        if typ in (None, "unreserved_port_t", "reserved_port_t", "hi_reserved_port_t", "ephemeral_port_t"):
            r = run(["semanage", "port", "-a", "-t", "http_port_t", "-p", proto, str(port)], timeout=120)
            if not r.ok and "already defined" in r.out:
                r = run(["semanage", "port", "-m", "-t", "http_port_t", "-p", proto, str(port)], timeout=120)
            if r.ok:
                changes.append(f"SELinux: labelled {proto}/{port} as http_port_t")
                _port_cache.clear()
            else:
                errors.append(f"SELinux: could not label {proto}/{port}: {r.out}")
        else:
            errors.append(
                f"SELinux: {proto}/{port} is labelled {typ} (used by another service), so nginx may not bind it. "
                f"Pick another port, or relabel deliberately: semanage port -m -t http_port_t -p {proto} {port}"
            )
    return changes, errors


def ensure_booleans(names: Iterable[str]) -> List[str]:
    changes = []
    if not selinux_enabled():
        return changes
    for name in names:
        r = run(["getsebool", name])
        if r.ok and r.out.strip().endswith("--> on"):
            continue
        r = run(["setsebool", "-P", name, "on"], timeout=180)
        changes.append(f"SELinux: set {name}=on" if r.ok else f"SELinux: failed to set {name}: {r.out}")
    return changes


def restorecon(*targets: Path) -> None:
    if selinux_enabled() and have("restorecon"):
        run(["restorecon", "-RF", *[str(t) for t in targets if t.exists()]], timeout=120)


def recent_denials(minutes: int = 60) -> List[str]:
    if not have("ausearch"):
        return []
    r = run(["ausearch", "-m", "AVC,USER_AVC", "-ts", "recent" if minutes <= 10 else "today", "-i"], timeout=60)
    if not r.ok:
        return []
    return [ln for ln in r.out.splitlines() if "denied" in ln and ("nginx" in ln or "httpd" in ln)][-50:]


def firewalld_running() -> bool:
    return run(["firewall-cmd", "--state"]).ok


def firewall_zone(configured: str = "") -> str:
    if configured:
        return configured
    r = run(["firewall-cmd", "--get-default-zone"])
    return r.out.strip() if r.ok else "public"


def _fw(zone: str, *args: str) -> Result:
    rt = run(["firewall-cmd", f"--zone={zone}", *args], timeout=60)
    pm = run(["firewall-cmd", "--permanent", f"--zone={zone}", *args], timeout=60)
    ok = (rt.ok or "ALREADY_ENABLED" in rt.out or "NOT_ENABLED" in rt.out) and (
        pm.ok or "ALREADY_ENABLED" in pm.out or "NOT_ENABLED" in pm.out
    )
    return Result(ok, (rt.out + "\n" + pm.out).strip())


def _load_state() -> dict:
    try:
        return json.loads(paths.FIREWALL_STATE.read_text())
    except (FileNotFoundError, ValueError):
        return {"ports": [], "rich": [], "zone": None}


def _save_state(state: dict) -> None:
    paths.FIREWALL_STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = paths.FIREWALL_STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    os.replace(tmp, paths.FIREWALL_STATE)


def admin_rich_rules(cidrs: Iterable[str], port: int) -> List[str]:
    import ipaddress

    rules = []
    for c in cidrs:
        fam = "ipv6" if ipaddress.ip_network(c, strict=False).version == 6 else "ipv4"
        rules.append(f'rule family="{fam}" source address="{c}" port port="{port}" protocol="tcp" accept')
    return rules


def sync_firewall(zone: str, ports: Set[Tuple[int, str]], rich: List[str]) -> Tuple[List[str], List[str]]:
    """Open exactly the ports/rules Sallyport manages; never touch anything else."""
    changes: List[str] = []
    errors: List[str] = []
    if not firewalld_running():
        return changes, ["firewalld is not running; firewall left unchanged"]
    state = _load_state()
    old_zone = state.get("zone") or zone
    want_ports = {f"{p}/{proto}" for p, proto in ports}
    have_ports = set(state.get("ports", []))
    want_rich = set(rich)
    have_rich = set(state.get("rich", []))
    if old_zone != zone:
        for p in have_ports:
            _fw(old_zone, f"--remove-port={p}")
        for rr in have_rich:
            _fw(old_zone, f"--remove-rich-rule={rr}")
        have_ports, have_rich = set(), set()
    for svc in ("http", "https"):
        r = run(["firewall-cmd", f"--zone={zone}", "--query-service", svc])
        if not r.ok:
            if _fw(zone, f"--add-service={svc}"):
                changes.append(f"firewalld: enabled service {svc} in zone {zone}")
    for p in sorted(want_ports - have_ports):
        r = _fw(zone, f"--add-port={p}")
        (changes if r.ok else errors).append(f"firewalld: open {p}" if r.ok else f"firewalld: open {p} failed: {r.out}")
    for p in sorted(have_ports - want_ports):
        r = _fw(zone, f"--remove-port={p}")
        (changes if r.ok else errors).append(f"firewalld: closed {p}" if r.ok else f"firewalld: close {p} failed: {r.out}")
    for rr in sorted(want_rich - have_rich):
        r = _fw(zone, f"--add-rich-rule={rr}")
        (changes if r.ok else errors).append(f"firewalld: added {rr}" if r.ok else f"firewalld: rule failed: {r.out}")
    for rr in sorted(have_rich - want_rich):
        r = _fw(zone, f"--remove-rich-rule={rr}")
        (changes if r.ok else errors).append(f"firewalld: removed {rr}" if r.ok else f"firewalld: remove failed: {r.out}")
    _save_state({"zone": zone, "ports": sorted(want_ports), "rich": sorted(want_rich)})
    return changes, errors


CONFLICTING_SERVICES = ("httpd", "apache2", "lighttpd", "caddy", "haproxy", "traefik", "varnish", "envoy")


def service_states() -> List[dict]:
    out = []
    for svc in CONFLICTING_SERVICES:
        r = run(["systemctl", "show", f"{svc}.service", "-p", "LoadState,ActiveState,UnitFileState"])
        if not r.ok:
            continue
        props = dict(line.split("=", 1) for line in r.out.splitlines() if "=" in line)
        if props.get("LoadState") in ("not-found", None):
            continue
        out.append({
            "name": svc,
            "active": props.get("ActiveState"),
            "enabled": props.get("UnitFileState"),
        })
    return out
