"""Host checks: services, journal, SELinux, firewall, updates, CVEs, certificates, TLS, upstreams, shell."""
from __future__ import annotations

import datetime as dt
import os
import re
import socket
import ssl
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from sqlalchemy import select

from .. import db, paths
from ..db.models import Certificate, Upstream, utcnow
from . import config
from .common import audit, one, run, since_ts
from .protocol import ToolError, tool

UNITS = ("nginx", "sallyport-agent", "sallyport-web", "sallyport-collector", "sallyport-cloudflared",
         "postgresql-17", "firewalld", "auditd")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TLS_VERSIONS = (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3))


@tool("Host health")
def host_health() -> Dict[str, Any]:
    """Service states (nginx, Sallyport agent/web/collector/cloudflared, PostgreSQL, firewalld, auditd), load,
    memory, disk, log sizes, and collector lag (newest stored request vs the live log)."""
    svc = {}
    for u in UNITS:
        r = run(["systemctl", "show", u, "-p", "ActiveState,SubState,NRestarts,ActiveEnterTimestamp,UnitFileState"])
        svc[u] = dict(l.split("=", 1) for l in r["stdout"].splitlines() if "=" in l)
    st = os.statvfs("/")
    var = os.statvfs("/var")
    mem = dict(l.split(":", 1) for l in Path("/proc/meminfo").read_text().splitlines()[:5])
    logs = {str(p): p.stat().st_size for p in paths.NGINX_LOG_DIR.glob("*") if p.is_file()}
    newest = one("SELECT max(ts) AS ts FROM http_requests")
    lag = None
    try:
        mtime = dt.datetime.fromtimestamp(paths.HTTP_LOG.stat().st_mtime, dt.timezone.utc)
        if newest.get("ts"):
            lag = round((mtime - newest["ts"]).total_seconds(), 1)
    except OSError:
        pass
    return {
        "services": svc, "loadavg": os.getloadavg(), "uptime_s": float(Path("/proc/uptime").read_text().split()[0]),
        "memory": {k: v.strip() for k, v in mem.items()},
        "disk_free_gb": {"/": round(st.f_bavail * st.f_frsize / 1e9, 2), "/var": round(var.f_bavail * var.f_frsize / 1e9, 2)},
        "log_files_bytes": logs, "newest_request_in_db": newest.get("ts"), "collector_lag_s": lag,
    }


@tool("Journal", unit="systemd unit, e.g. sallyport-collector, nginx", since="15m, 24h, 7d or ISO time",
      lines="Max lines", grep="Regex filter", priority="Max priority: 0 emerg .. 7 debug")
def journal(unit: str = "sallyport-collector", since: str = "1h", lines: int = 200, grep: Optional[str] = None,
            priority: int = 7) -> Dict[str, Any]:
    """journalctl output for a unit (Sallyport components, nginx, postgresql-17, sshd, firewalld...)."""
    if not re.fullmatch(r"[\w@.\-]+", unit):
        raise ToolError("Bad unit name")
    t = since_ts(since).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    cmd = ["journalctl", "-u", unit, "--since", t, "--no-pager", "-o", "short-iso", "-p", str(int(priority)),
           "-n", str(max(1, min(int(lines), 5000)))]
    if grep:
        cmd += ["-g", grep]
    r = run(cmd, timeout=60)
    return {"unit": unit, "rc": r["rc"], "lines": r["stdout"].splitlines(), "stderr": r["stderr"][-500:]}


@tool("SELinux denials", since="Window start")
def selinux_denials(since: str = "24h") -> Dict[str, Any]:
    """AVC denials from the audit log with a per-source/target summary (nginx port or file label problems show
    up here after config changes)."""
    t = since_ts(since).astimezone()
    r = run(["ausearch", "-m", "AVC,USER_AVC", "-ts", t.strftime("%m/%d/%Y"), t.strftime("%H:%M:%S"), "-i"], timeout=60)
    text = r["stdout"]
    summary: Dict[str, int] = {}
    for m in re.finditer(r"denied\s+\{ ([^}]+) \}.*?comm=(\S+).*?scontext=(\S+) tcontext=(\S+) tclass=(\S+)", text):
        k = f"{m.group(2)} {m.group(1).strip()} {m.group(4).split(':')[2] if m.group(4).count(':') >= 2 else m.group(4)} ({m.group(5)})"
        summary[k] = summary.get(k, 0) + 1
    mode = run(["getenforce"])["stdout"].strip()
    return {"mode": mode, "count": text.count("type=AVC") + text.count("type=USER_AVC"), "summary": summary,
            "raw_tail": text[-8000:], "note": r["stderr"].strip()[-300:] if r["rc"] not in (0, 1) else ""}


@tool("Firewall and listeners")
def firewall_status() -> Dict[str, Any]:
    """firewalld active zones with services, ports and rich rules, plus every listening TCP/UDP socket and its
    process. Use to confirm only intended ports are exposed."""
    zones = {}
    active = run(["firewall-cmd", "--get-active-zones"])["stdout"]
    for z in [l for l in active.splitlines() if l and not l.startswith(" ")]:
        zones[z] = run(["firewall-cmd", "--zone", z, "--list-all"])["stdout"]
    ss = run(["ss", "-H", "-tulpn"])["stdout"].splitlines()
    return {"firewalld_state": run(["firewall-cmd", "--state"])["stdout"].strip(), "zones": zones, "listening": ss}


@tool("OS security updates", refresh="Refresh repo metadata first (slower)")
def security_updates(refresh: bool = False) -> Dict[str, Any]:
    """RHEL registration and repo state, pending security advisories (dnf updateinfo), and installed versions of
    nginx, openssl, PostgreSQL, python, kernel. Broken repos are skipped and reported."""
    base = ["dnf", "-q", "--setopt=skip_if_unavailable=True"]
    if refresh:
        run(base + ["makecache"], timeout=300)
    adv = run(base + ["updateinfo", "list", "--security"], timeout=300)
    upd = run(base + ["check-update"], timeout=300)
    pk = run(["rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n", "nginx", "openssl", "postgresql17-server",
              "python3", "kernel", "cloudflared", "openssh-server"])
    reg = run(["subscription-manager", "status"])
    return {
        "registered": any(k in reg["stdout"] for k in ("Current", "Disabled", "Registered", "Simple Content Access")),
        "subscription_status": reg["stdout"].strip()[-400:] or reg["stderr"].strip()[-400:],
        "repos": run(base + ["repolist"])["stdout"].splitlines(),
        "repo_errors": [l for l in (adv["stderr"] + upd["stderr"]).splitlines() if "rror" in l][:20],
        "security_advisories": adv["stdout"].splitlines()[:300],
        "pending_updates": [l for l in upd["stdout"].splitlines() if l.strip()][:300],
        "installed": pk["stdout"].splitlines(),
        "running_kernel": os.uname().release,
    }


def _nvd(cpe: str) -> List[Dict[str, Any]]:
    key = config.secret("NVD_API_KEY")
    r = requests.get(NVD_URL, params={"virtualMatchString": cpe, "resultsPerPage": 200},
                     headers={"apiKey": key} if key else {}, timeout=60)
    r.raise_for_status()
    out = []
    for item in r.json().get("vulnerabilities", []):
        c = item["cve"]
        m = c.get("metrics", {})
        metric = (m.get("cvssMetricV31") or m.get("cvssMetricV40") or m.get("cvssMetricV30") or m.get("cvssMetricV2") or [{}])[0]
        d = metric.get("cvssData", {})
        out.append({"id": c["id"], "published": c.get("published", "")[:10], "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity") or metric.get("baseSeverity"), "kev": bool(c.get("cisaExploitAdd")),
                    "summary": next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")[:300]})
    return sorted(out, key=lambda x: -(x["score"] or 0))


@tool("Version CVEs", open_world=True, min_score="Only CVEs with CVSS >= this")
def version_cves(min_score: float = 7.0) -> Dict[str, Any]:
    """Look up NVD CVEs for the running nginx and OpenSSL versions. RHEL backports fixes without changing
    upstream versions, so treat hits as candidates and confirm with security_updates / Red Hat's CVE pages."""
    nv = run([paths.NGINX_BIN, "-v"])["stderr"]
    m = re.search(r"nginx/([\d.]+)", nv)
    osv = re.search(r"OpenSSL ([\d.]+[a-z]?)", ssl.OPENSSL_VERSION)
    targets = []
    if m:
        targets += [("nginx", f"cpe:2.3:a:f5:nginx:{m.group(1)}"), ("nginx (legacy CPE)", f"cpe:2.3:a:nginx:nginx:{m.group(1)}")]
    if osv:
        targets.append(("openssl", f"cpe:2.3:a:openssl:openssl:{osv.group(1)}"))
    out: Dict[str, Any] = {"nginx": m.group(1) if m else None, "openssl": osv.group(1) if osv else None, "cves": {},
                           "caveat": "Version-matched; RHEL backports fixes. Confirm against RHSA advisories."}
    seen: set = set()
    for label, cpe in targets:
        try:
            items = [c for c in _nvd(cpe) if c["id"] not in seen and (c["score"] or 0) >= min_score]
            seen.update(c["id"] for c in items)
            out["cves"][label] = items
        except requests.RequestException as exc:
            out["cves"][label] = {"error": str(exc)[:300]}
        time.sleep(0 if config.secret("NVD_API_KEY") else 6)
    return out


def _cert_info(cert: Any) -> Dict[str, Any]:
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    exp = cert.not_valid_after_utc
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(), "sans": sans[:50],
            "not_after": exp, "days_left": (exp - utcnow()).days,
            "key": f"{type(cert.public_key()).__name__} {getattr(cert.public_key(), 'key_size', '')}",
            "sha256": cert.fingerprint(hashes.SHA256()).hex()}


@tool("Certificates", warn_days="Flag certificates expiring within this many days")
def certificates(warn_days: int = 21) -> Dict[str, Any]:
    """Sallyport certificates (status, renewal, last error) checked against the actual files on disk: expiry,
    SANs, issuer, chain length; plus the admin/fallback certificates in /etc/sallyport/ssl."""
    out = []
    with db.scope() as s:
        for c in s.execute(select(Certificate).order_by(Certificate.name)).scalars():
            row: Dict[str, Any] = {"id": c.id, "name": c.name, "kind": c.kind, "domains": c.domains, "status": c.status,
                                   "auto_renew": c.auto_renew, "last_issued_at": c.last_issued_at,
                                   "last_error": (c.last_error or "")[-500:] or None, "cert_path": c.cert_path}
            if c.cert_path:
                try:
                    chain = x509.load_pem_x509_certificates(Path(c.cert_path).read_bytes())
                    row.update(_cert_info(chain[0]), chain_length=len(chain))
                    missing = [d for d in c.domains or [] if d not in row["sans"]]
                    if missing:
                        row["domains_not_in_cert"] = missing
                except (OSError, ValueError) as exc:
                    row["file_error"] = str(exc)[:200]
            if row.get("days_left") is not None:
                row["flag"] = "expired" if row["days_left"] < 0 else "expiring" if row["days_left"] < warn_days else "ok"
            out.append(row)
    local = []
    for p in sorted(paths.SSL_DIR.glob("*.crt")) + sorted(paths.SSL_DIR.glob("*.pem")):
        try:
            local.append({"path": str(p), **_cert_info(x509.load_pem_x509_certificates(p.read_bytes())[0])})
        except (OSError, ValueError):
            pass
    return {"certificates": sorted(out, key=lambda r: r.get("days_left", 99999)), "sallyport_ssl_dir": local}


@tool("TLS probe", open_world=True, server_name="SNI name to request", host="Address to connect to", port="Port")
def tls_probe(server_name: str, host: str = "127.0.0.1", port: int = 443) -> Dict[str, Any]:
    """Which TLS versions and ciphers a listener accepts for an SNI name, and the certificate it serves.
    TLS 1.0/1.1 accepted, a wrong certificate, or an unknown name getting a handshake are findings."""
    res: Dict[str, Any] = {"server_name": server_name, "host": host, "port": port, "protocols": {}}
    for label, ver in TLS_VERSIONS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, ssl.SSLError):
            res["protocols"][label] = "untestable with local OpenSSL"
            continue
        try:
            with socket.create_connection((host, port), timeout=5) as sock, \
                    ctx.wrap_socket(sock, server_hostname=server_name) as t:
                res["protocols"][label] = f"accepted ({t.cipher()[0]})"
                if "cert" not in res:
                    res["cert"] = _cert_info(x509.load_der_x509_certificate(t.getpeercert(binary_form=True)))
        except ssl.SSLError as exc:
            res["protocols"][label] = f"refused ({exc.reason or type(exc).__name__})"
        except OSError as exc:
            res["protocols"][label] = f"error ({exc})"
    return res


@tool("Upstream reachability", timeout_s="Connect timeout per server")
def upstream_check(timeout_s: float = 3.0) -> List[Dict[str, Any]]:
    """TCP connect test from this host to every upstream server Sallyport routes to, with latency."""
    out = []
    with db.scope() as s:
        for u in s.execute(select(Upstream).order_by(Upstream.name)).scalars():
            for sv in u.servers:
                t0 = time.monotonic()
                row = {"upstream": u.name, "protocol": u.protocol, "server": f"{sv.address}:{sv.port}",
                       "down_flag": sv.down, "backup": sv.backup}
                try:
                    with socket.create_connection((sv.address, sv.port), timeout=timeout_s):
                        row.update(ok=True, ms=round((time.monotonic() - t0) * 1000, 1))
                except OSError as exc:
                    row.update(ok=False, error=str(exc))
                out.append(row)
    return out


@tool("Sallyport doctor")
def sallyport_doctor() -> Dict[str, Any]:
    """Run `sallyport-ctl doctor`: nginx, SELinux, ports, firewalld, agent, database and denial checks."""
    r = run(["/usr/local/sbin/sallyport-ctl", "doctor"], timeout=180)
    return {"rc": r["rc"], "output": (r["stdout"] + r["stderr"])[-60000:]}


@tool("Run shell command", read_only=False, destructive=True, open_world=True,
      command="Shell command run as root on the Sallyport host", timeout_s="Timeout in seconds")
def run_shell(command: str, timeout_s: int = 0) -> Dict[str, Any]:
    """Run a command as root (bash -lc). For anything the other tools do not cover. Every call is written to
    Sallyport's audit log. Do not edit /etc/nginx/sallyport/* or nginx.conf by hand: Sallyport regenerates them;
    change the database through the other tools and apply instead. Disable with SALLYPORT_MCP_ALLOW_SHELL=0."""
    if not config.flag("SALLYPORT_MCP_ALLOW_SHELL"):
        raise ToolError("Shell access is disabled (SALLYPORT_MCP_ALLOW_SHELL=0 in /etc/sallyport/mcp.env)")
    t = int(timeout_s) or config.num("SALLYPORT_MCP_SHELL_TIMEOUT")
    audit("mcp.shell", command[:128], {"command": command[:4000]})
    r = run(["bash", "-lc", command], timeout=max(1, min(t, 3600)))
    return r


def _safe(fn: Any, *a: Any, **k: Any) -> Any:
    try:
        return fn(*a, **k)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


@tool("Security report", since="Traffic window")
def security_report(since: str = "24h") -> Dict[str, Any]:
    """One-call posture check: traffic and attack summary, unbanned threats, shield gaps with possible exposure,
    brute-force and scanner suspects, weak host settings, certificates, service health, SELinux denials and
    OS update state. Start here for a review."""
    from . import defense, traffic
    gaps = _safe(traffic.shield_gaps, since, None, 100000, 25)
    return {
        "generated_at": utcnow(),
        "overview": _safe(traffic.traffic_overview, since),
        "exploits": _safe(lambda: traffic.exploit_activity(since)["by_rule"][:15]),
        "ban_candidates": _safe(lambda: traffic.ban_candidates(since)["candidates"][:25]),
        "shield_gaps": gaps,
        "brute_force": _safe(lambda: traffic.brute_force_suspects(since)["suspects"][:20]),
        "scanners": _safe(lambda: traffic.scanner_suspects(since)["unbanned_suspects"][:20]),
        "hosts": _safe(lambda: [h for h in defense.host_security_review("7d")["hosts"] if h["findings"]]),
        "certificates": _safe(lambda: [c for c in certificates()["certificates"] if c.get("flag") != "ok"]),
        "health": _safe(host_health),
        "selinux": _safe(lambda: {k: v for k, v in selinux_denials(since).items() if k != "raw_tail"}),
        "updates": _safe(lambda: {k: v for k, v in security_updates(False).items()
                                  if k in ("registered", "repo_errors", "security_advisories", "installed")}),
    }

