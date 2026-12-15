"""Filesystem locations. Every path can be overridden with an env var (used by tests)."""
from __future__ import annotations

import os
from pathlib import Path


def _p(env: str, default: str) -> Path:
    return Path(os.environ.get(env, default))


ETC_DIR = _p("SALLYPORT_ETC_DIR", "/etc/sallyport")
STATE_DIR = _p("SALLYPORT_STATE_DIR", "/var/lib/sallyport")
RUN_DIR = _p("SALLYPORT_RUN_DIR", "/run/sallyport")
VENV_DIR = _p("SALLYPORT_VENV_DIR", "/usr/local/lib/sallyport/venv")

NGINX_DIR = _p("SALLYPORT_NGINX_DIR", "/etc/nginx")
NGINX_BIN = os.environ.get("SALLYPORT_NGINX_BIN", "/usr/sbin/nginx")
NGINX_MODULES_GLOB = os.environ.get("SALLYPORT_NGINX_MODULES", "/usr/share/nginx/modules/*.conf")
NGINX_ERROR_LOG = _p("SALLYPORT_NGINX_ERROR_LOG", "/var/log/nginx/error.log")
NGINX_PID = os.environ.get("SALLYPORT_NGINX_PID", "/run/nginx.pid")
NGINX_USER = os.environ.get("SALLYPORT_NGINX_USER", "nginx")

# Relative to NGINX_DIR; includes stay relative so a staging copy validates with `nginx -t -c`.
MANAGED_NAME = "sallyport"
LEGACY_HTTP_GLOB = str(NGINX_DIR / "conf.d" / "*.conf")
LEGACY_STREAM_GLOB = str(NGINX_DIR / "stream.d" / "*.conf")

NGINX_LOG_DIR = _p("SALLYPORT_NGINX_LOG_DIR", "/var/log/nginx/sallyport")
HTTP_LOG = NGINX_LOG_DIR / "access.json"
STREAM_LOG = NGINX_LOG_DIR / "stream.json"

AGENT_SOCKET = RUN_DIR / "agent.sock"

KEYS_DIR = ETC_DIR / "keys"
AGENT_PRIVATE_KEY = KEYS_DIR / "agent.key"
AGENT_PUBLIC_KEY = KEYS_DIR / "agent.pub"
PROXY_SECRET_FILE = ETC_DIR / "proxy-secret"
SSL_DIR = ETC_DIR / "ssl"
LE_CONFIG_DIR = ETC_DIR / "letsencrypt"

LE_WORK_DIR = STATE_DIR / "letsencrypt-work"
LE_LOGS_DIR = STATE_DIR / "letsencrypt-logs"
CREDS_DIR = STATE_DIR / "credentials"
GEO_DIR = STATE_DIR / "geo"
ACME_WEBROOT = STATE_DIR / "acme-webroot"
BACKUP_DIR = STATE_DIR / "backups"
COLLECTOR_STATE_DIR = STATE_DIR / "collector"
FIREWALL_STATE = STATE_DIR / "firewall.json"

CERTBOT_BIN = os.environ.get("SALLYPORT_CERTBOT_BIN", str(VENV_DIR / "bin" / "certbot"))
SYSTEM_CA_BUNDLE = "/etc/pki/tls/certs/ca-bundle.crt"

# Loopback ports used internally (labelled http_port_t by the installer).
INTERNAL_PORT_RANGE = (10440, 10499)
MUX_HTTPS_PORT = 10443
BLACKHOLE_PORT = 10441
PASSTHROUGH_PORT_BASE = 10450
PASSTHROUGH_PORT_MAX = 10479
# cloudflared (Cloudflare Tunnel) connects here; requests carry CF-Connecting-IP.
TUNNEL_PORT = 10480

CLOUDFLARED_BIN = os.environ.get("SALLYPORT_CLOUDFLARED_BIN", "/usr/bin/cloudflared")
CLOUDFLARED_UNIT = "sallyport-cloudflared.service"
CLOUDFLARED_TOKEN = ETC_DIR / "cloudflared" / "token"
CLOUDFLARED_METRICS = "127.0.0.1:20241"

# Self-updates: the source and trusted keys are root-owned files, never settings the panel can change.
UPDATE_CONF = ETC_DIR / "update.conf"
UPDATE_SIGNERS = ETC_DIR / "update" / "allowed_signers"
UPDATE_DIR = STATE_DIR / "updates"
UPDATE_STATUS = UPDATE_DIR / "status.json"
UPDATE_UNIT = "sallyport-update"
ENVS_DIR = VENV_DIR.parent / "envs"
