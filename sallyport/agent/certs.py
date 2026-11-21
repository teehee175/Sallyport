"""Certbot (DNS-01, HTTP-01 webroot), self-signed and existing certificates, and the symlinks nginx uses."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import secrets
import socket
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import select

from .. import db, paths, security
from .. import settings as settings_mod
from .. import validate as v
from ..db.models import Certificate, DnsProvider, utcnow
from ..nginx.render import ADMIN_CERT, FALLBACK_CERT, cert_link_paths, certificate_files
from . import system

log = logging.getLogger("sallyport.agent.certs")

# "existing" certificates may only point inside these trees.
ALLOWED_CERT_ROOTS = ("/etc/letsencrypt/", "/etc/pki/", "/etc/ssl/", "/etc/nginx/", str(paths.ETC_DIR) + "/")
RENEW_BEFORE = dt.timedelta(days=30)


class CertError(Exception):
    pass


def _allowed(path: str) -> bool:
    real = os.path.realpath(path)
    return any(real.startswith(r) or path.startswith(r) for r in ALLOWED_CERT_ROOTS)


def inspect_files(cert_path: str, key_path: str) -> dict:
    """Validate a certificate/key pair the agent can read (web cannot read keys)."""
    if not cert_path or not key_path:
        raise CertError("certificate and key paths are required")
    for p in (cert_path, key_path):
        if not os.path.isabs(p) or not _allowed(p):
            raise CertError(f"{p}: only files under {', '.join(ALLOWED_CERT_ROOTS)} may be used")
        if not os.path.isfile(p):
            raise CertError(f"{p}: file not found")
    try:
        info = security.cert_info(Path(cert_path))
    except Exception:
        raise CertError(f"{cert_path}: not a PEM certificate") from None
    try:
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        from cryptography import x509

        crt = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        if crt.public_key().public_numbers() != key.public_key().public_numbers():
            raise CertError("private key does not match the certificate")
    except CertError:
        raise
    except Exception:
        raise CertError(f"{key_path}: not a readable unencrypted PEM private key") from None
    return {"not_after": info["not_after"].isoformat(), "issuer": info["issuer"], "sans": info["sans"]}


def scan_letsencrypt(root: str = "/etc/letsencrypt/live") -> List[dict]:
    """Certificates already on the box (e.g. from a system certbot) that can be imported."""
    out = []
    base = Path(root)
    if not base.is_dir():
        return out
    for d in sorted(base.iterdir()):
        crt, key = d / "fullchain.pem", d / "privkey.pem"
        if not crt.exists():
            continue
        try:
            info = security.cert_info(crt)
            out.append({"name": d.name, "cert_path": str(crt), "key_path": str(key),
                        "not_after": info["not_after"].isoformat(), "sans": info["sans"]})
        except Exception as exc:
            out.append({"name": d.name, "error": str(exc)})
    return out


def ensure_base_certs(server_ip: str = "") -> List[str]:
    notes = []
    paths.SSL_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.SSL_DIR, 0o750)
    fb_crt, fb_key = Path(FALLBACK_CERT[0]), Path(FALLBACK_CERT[1])
    if not fb_crt.exists() or not fb_key.exists():
        security.make_self_signed(fb_crt, fb_key, "Sallyport fallback", dns_names=["fallback.invalid"])
        notes.append("generated fallback certificate")
    ad_crt, ad_key = Path(ADMIN_CERT[0]), Path(ADMIN_CERT[1])
    want_ips = [server_ip] if server_ip else []
    regen = not ad_crt.exists() or not ad_key.exists()
    if not regen and want_ips:
        try:
            regen = server_ip not in security.cert_info(ad_crt)["sans"]
        except Exception:
            regen = True
    if regen:
        host = socket.gethostname()
        dns = [host] if "." in host or host.isalnum() else []
        security.make_self_signed(ad_crt, ad_key, server_ip or host, dns_names=dns, ip_addrs=want_ips)
        notes.append(f"generated admin panel certificate for {server_ip or host}")
    return notes


def _target(cert: Certificate) -> Optional[Tuple[str, str]]:
    crt, key = certificate_files(cert)
    if cert.kind == "existing" and (not _allowed(crt) or not _allowed(key)):
        return None
    if crt and key and os.path.isfile(crt) and os.path.isfile(key):
        return crt, key
    return None


def _point(link: Path, target: str) -> None:
    if link.is_symlink() and os.readlink(link) == target:
        return
    tmp = link.with_name(link.name + f".tmp{secrets.token_hex(4)}")
    os.symlink(target, tmp)
    os.replace(tmp, link)


def sync_links(certs: Iterable[Certificate]) -> Dict[int, bool]:
    """Point ssl/live/cert-<id>.{crt,key} at real files (or the fallback). Returns readiness."""
    live = paths.SSL_DIR / "live"
    live.mkdir(parents=True, exist_ok=True)
    os.chmod(live, 0o750)
    ready: Dict[int, bool] = {}
    keep = set()
    for cert in certs:
        target = _target(cert)
        ready[cert.id] = target is not None
        crt_link, key_link = (Path(p) for p in cert_link_paths(cert.id))
        _point(crt_link, (target or FALLBACK_CERT)[0])
        _point(key_link, (target or FALLBACK_CERT)[1])
        keep.update({crt_link.name, key_link.name})
    for p in live.iterdir():
        if p.name not in keep and p.is_symlink():
            p.unlink()
    return ready


def _creds(provider: DnsProvider) -> dict:
    if not provider.credentials_sealed:
        raise CertError(f"DNS provider '{provider.name}' has no credentials")
    try:
        return json.loads(security.unseal(provider.credentials_sealed))
    except Exception:
        raise CertError(f"DNS provider '{provider.name}': credentials cannot be decrypted (agent key changed?)") from None


def _clean_env() -> Dict[str, str]:
    keep = ("PATH", "LANG", "LC_ALL", "HOME", "TZ")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.setdefault("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("HOME", "/root")
    return env


def certbot_cmd(cert: Certificate, provider: Optional[DnsProvider], email: str, staging: bool,
                creds_file: Optional[Path], propagation: int) -> List[str]:
    cmd = [
        paths.CERTBOT_BIN, "certonly", "--non-interactive", "--agree-tos",
        "--config-dir", str(paths.LE_CONFIG_DIR),
        "--work-dir", str(paths.LE_WORK_DIR),
        "--logs-dir", str(paths.LE_LOGS_DIR),
        "--cert-name", f"sp-{cert.id}",
        "--keep-until-expiring", "--renew-with-new-domains",
        "--key-type", "rsa" if cert.key_type == "rsa" else "ecdsa",
    ]
    cmd += ["--email", email] if email else ["--register-unsafely-without-email"]
    if staging or cert.staging:
        cmd.append("--test-cert")
    if cert.kind == "acme_http":
        cmd += ["--webroot", "-w", str(paths.ACME_WEBROOT)]
    elif provider is not None and provider.kind == "cloudflare":
        cmd += ["--dns-cloudflare", "--dns-cloudflare-credentials", str(creds_file),
                "--dns-cloudflare-propagation-seconds", str(propagation)]
    elif provider is not None and provider.kind == "route53":
        cmd += ["--dns-route53"]
    else:
        raise CertError("unsupported certificate/provider combination")
    for d in cert.domains or []:
        cmd += ["-d", d]
    return cmd


def issue(cert_id: int, log_fn: Callable[[str], None] = log.info) -> bool:
    with db.scope() as s:
        cert = s.get(Certificate, cert_id)
        if cert is None:
            raise CertError(f"certificate {cert_id} not found")
        provider = cert.dns_provider
        email = settings_mod.get(s, "acme.email") or ""
        staging = bool(settings_mod.get(s, "acme.staging"))
        s.expunge_all()
    try:
        domains = v.domains(cert.domains or [], allow_wildcard=cert.kind in ("acme_dns", "selfsigned"))
        if not domains and cert.kind != "existing":
            raise CertError("certificate has no domains")
        cert.domains = domains
        info = _issue(cert, provider, email, staging, log_fn)
    except (CertError, v.ValidationError) as exc:
        _record(cert_id, ok=False, error=str(exc))
        log_fn(f"ERROR: {exc}")
        return False
    _record(cert_id, ok=True, info=info)
    log_fn(f"certificate valid until {info['not_after']}")
    activate(log_fn)
    return True


def _issue(cert: Certificate, provider: Optional[DnsProvider], email: str, staging: bool,
           log_fn: Callable[[str], None]) -> dict:
    if cert.kind == "selfsigned":
        crt, key = (Path(p) for p in certificate_files(cert))
        security.make_self_signed(crt, key, cert.domains[0], dns_names=cert.domains)
        log_fn(f"generated self-signed certificate for {', '.join(cert.domains)}")
        return _info(crt)
    if cert.kind == "existing":
        res = inspect_files(cert.cert_path or "", cert.key_path or "")
        log_fn(f"existing certificate OK ({', '.join(res['sans'])})")
        return _info(Path(cert.cert_path or ""))
    if cert.kind == "acme_dns" and provider is None:
        raise CertError("DNS-01 certificates need a DNS provider")
    if not os.path.exists(paths.CERTBOT_BIN):
        raise CertError(f"certbot not found at {paths.CERTBOT_BIN}")
    for d in (paths.LE_CONFIG_DIR, paths.LE_WORK_DIR, paths.LE_LOGS_DIR, paths.CREDS_DIR, paths.ACME_WEBROOT):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.CREDS_DIR, 0o700)
    env = _clean_env()
    creds_file: Optional[Path] = None
    propagation = int(getattr(provider, "propagation_seconds", 30) or 30)
    try:
        if provider is not None and cert.kind == "acme_dns":
            creds = _creds(provider)
            if provider.kind == "cloudflare":
                creds_file = paths.CREDS_DIR / f"cloudflare-{provider.id}-{secrets.token_hex(4)}.ini"
                fd = os.open(creds_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as fh:
                    if creds.get("api_token"):
                        fh.write(f"dns_cloudflare_api_token = {creds['api_token']}\n")
                    else:
                        fh.write(f"dns_cloudflare_email = {creds.get('email', '')}\n")
                        fh.write(f"dns_cloudflare_api_key = {creds.get('api_key', '')}\n")
            elif provider.kind == "route53" and creds.get("mode", "keys") == "keys":
                env["AWS_ACCESS_KEY_ID"] = creds.get("access_key_id", "")
                env["AWS_SECRET_ACCESS_KEY"] = creds.get("secret_access_key", "")
                if creds.get("session_token"):
                    env["AWS_SESSION_TOKEN"] = creds["session_token"]
                env["AWS_CONFIG_FILE"] = "/dev/null"
                env["AWS_SHARED_CREDENTIALS_FILE"] = "/dev/null"
        cmd = certbot_cmd(cert, provider, email, staging, creds_file, propagation)
        log_fn("$ " + " ".join(cmd))
        r = system.run(cmd, timeout=900, env=env)
        for line in r.out.splitlines()[-60:]:
            log_fn(line)
        if not r.ok:
            raise CertError("certbot failed (see output above)")
    finally:
        if creds_file is not None:
            try:
                creds_file.unlink()
            except FileNotFoundError:
                pass
    crt, _ = certificate_files(cert)
    system.restorecon(paths.LE_CONFIG_DIR)
    return _info(Path(crt))


def _info(crt: Path) -> dict:
    info = security.cert_info(crt)
    return {"not_after": info["not_after"], "issuer": info["issuer"][:255]}


def _record(cert_id: int, ok: bool, info: Optional[dict] = None, error: Optional[str] = None) -> None:
    with db.scope() as s:
        cert = s.get(Certificate, cert_id)
        if cert is None:
            return
        if ok and info:
            cert.status = "valid"
            cert.not_after = info["not_after"]
            cert.issuer = info["issuer"]
            cert.last_error = None
            cert.last_issued_at = utcnow()
        else:
            cert.status = "error"
            cert.last_error = (error or "unknown error")[:4000]


def activate(log_fn: Callable[[str], None] = log.info) -> None:
    """Repoint certificate links and reload nginx with the currently applied config."""
    with db.scope() as s:
        certs = list(s.execute(select(Certificate)).scalars())
        s.expunge_all()
    sync_links(certs)
    system.restorecon(paths.SSL_DIR)
    if not (paths.NGINX_DIR / paths.MANAGED_NAME).exists():
        return
    t = system.nginx_test()
    if not t.ok:
        log_fn(f"nginx -t failed, not reloading: {t.out}")
        return
    r = system.nginx_reload()
    log_fn(r.out)


def refresh_existing(log_fn: Callable[[str], None] = log.info) -> None:
    """Pick up certificates renewed outside Sallyport (e.g. the system certbot)."""
    with db.scope() as s:
        for cert in s.execute(select(Certificate).where(Certificate.kind == "existing")).scalars():
            t = _target(cert)
            if t is None:
                cert.status = "error"
                cert.last_error = "certificate files not found"
                continue
            try:
                info = _info(Path(t[0]))
            except Exception as exc:
                cert.status = "error"
                cert.last_error = str(exc)[:1000]
                continue
            cert.not_after = info["not_after"]
            cert.issuer = info["issuer"]
            cert.status = "valid" if info["not_after"] > utcnow() else "expired"


def due_for_renewal() -> List[int]:
    now = utcnow()
    with db.scope() as s:
        rows = s.execute(
            select(Certificate).where(Certificate.kind.in_(("acme_dns", "acme_http")), Certificate.auto_renew.is_(True))
        ).scalars()
        return [c.id for c in rows if c.not_after is None or c.not_after - now < RENEW_BEFORE]


def test_provider(provider_id: int) -> dict:
    with db.scope() as s:
        p = s.get(DnsProvider, provider_id)
        if p is None:
            raise CertError("provider not found")
        s.expunge(p)
    creds = _creds(p)
    if p.kind == "cloudflare":
        import requests

        if creds.get("api_token"):
            headers = {"Authorization": f"Bearer {creds['api_token']}"}
            r = requests.get("https://api.cloudflare.com/client/v4/user/tokens/verify", headers=headers, timeout=20)
            if r.status_code != 200 or not r.json().get("success"):
                raise CertError(f"Cloudflare rejected the token (HTTP {r.status_code})")
        else:
            headers = {"X-Auth-Email": creds.get("email", ""), "X-Auth-Key": creds.get("api_key", "")}
        z = requests.get("https://api.cloudflare.com/client/v4/zones?per_page=50", headers=headers, timeout=20)
        if z.status_code != 200:
            raise CertError(f"Cloudflare zone listing failed (HTTP {z.status_code})")
        zones = [zone["name"] for zone in z.json().get("result", [])]
        return {"ok": True, "zones": zones}
    if p.kind == "route53":
        import boto3

        kwargs = {}
        if creds.get("mode", "keys") == "keys":
            kwargs = {
                "aws_access_key_id": creds.get("access_key_id"),
                "aws_secret_access_key": creds.get("secret_access_key"),
                "aws_session_token": creds.get("session_token") or None,
            }
        client = boto3.client("route53", **kwargs)
        zones = [z["Name"].rstrip(".") for z in client.list_hosted_zones().get("HostedZones", [])]
        return {"ok": True, "zones": zones}
    raise CertError(f"unknown provider kind {p.kind}")
