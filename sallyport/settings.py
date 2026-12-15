"""Typed key/value settings stored in the `settings` table, with defaults."""
from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import paths
from . import validate as v

PRIVATE_CIDRS = [
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]

DEFAULTS: Dict[str, Any] = {
    # Network identity
    "general.server_ip": "",
    "general.ipv6": True,
    # Admin panel exposure
    "admin.listen_ip": "",          # "" = all local addresses
    "admin.port": 8443,
    "admin.allowed_cidrs": [],      # empty = nobody (fail closed)
    "admin.fqdn": "",               # optional FQDN on :443
    "admin.fqdn_cert_id": None,
    # Unknown-host handling
    "catchall.http": "444",         # 444 | 403 | 404 | redirect
    "catchall.redirect_url": "",
    "catchall.https": "reject",     # reject (TLS handshake refused) | selfsigned (handshake, then 444)
    # SNI multiplexer on :443 (required for TLS passthrough hosts)
    "mux.enabled": False,
    # Blocking
    "security.block_status": 403,
    "security.exploit_shield": True, # global exploit rules (exploits.py)
    "security.exploit_disabled": [], # rule ids switched off
    "security.exploit_feed": [],     # patterns added by the exploit feed watcher
    "feeds.enabled": True,
    "feeds.auto_add": True,
    "feeds.min_severity": "medium",
    "feeds.expire_days": 30,         # 0 = never; entries that caught attacks are kept
    "feeds.max_patterns": 300,
    "feeds.max_per_run": 15,
    "feeds.notify_url": "",          # optional webhook (ntfy, Discord, Slack-compatible text POST)
    "feeds.notify_notices": True,    # include new KEVs that have no template yet
    "feeds.match_tags": ["wordpress", "wp-plugin", "wp-theme", "wp", "php", "apache", "httpd", "nginx", "java",
                         "spring", "springboot", "log4j", "tomcat", "vaultwarden", "bitwarden", "nagios", "crafty",
                         "minecraft", "uptime-kuma", "plex", "fortinet", "fortios", "fortigate", "fortiweb", "kev"],
    "security.exploit_extra": [],    # custom regexes, matched against the raw request
    "security.session_hours": 12,
    "security.idle_minutes": 60,
    "security.login_max_attempts": 5,
    "security.lockout_minutes": 15,
    "security.require_mfa": False,
    # Geo
    "geo.enabled": True,
    "geo.default_policy_id": None,
    "geo.city": True,
    "geo.ipv6": False,              # IPv6 geo-blocking (large tables); IPv6 is still geolocated in logs
    # Defaults applied to new hosts
    "bots.default_block_scanners": True,
    "bots.default_block_ai": False,
    "bots.default_block_tools": False,
    "bots.default_block_empty_ua": False,
    # Automatic banning (collector)
    "autoban.enabled": True,
    "autoban.window_minutes": 10,
    "autoban.probe_threshold": 5,
    "autoban.catchall_threshold": 15,
    "autoban.scanner_threshold": 3,
    "autoban.error_threshold": 60,
    "autoban.ban_minutes": 1440,
    "autoban.exploit_ban_minutes": 10080,  # first-hit ban for exploit rules; 0 = drop only
    "autoban.exempt_cidrs": list(PRIVATE_CIDRS),
    "autoban.restart_on_repeat": True,  # banned client repeats the offence: ban restarts from now
    "bans.cloudflare_sync": True,     # mirror active bans to Cloudflare IP Access Rules
    "bans.cloudflare_max": 1000,
    # Logging
    "logs.retention_days": 30,
    "logs.store_query": False,
    "logs.hidden_cidrs": [],  # hidden from Traffic logs unless asked for
    "logs.syslog_enabled": False,
    "logs.syslog_host": "",
    "logs.syslog_port": 514,
    "logs.syslog_proto": "udp",
    # nginx tuning
    "nginx.worker_connections": 4096,
    "nginx.rlimit_nofile": 16384,
    "nginx.client_max_body_size": "100m",
    "nginx.http2": True,
    "nginx.legacy_access_log": True,
    "nginx.include_legacy": True,
    # ACME
    "acme.email": "",
    "acme.staging": False,
    # Cloudflare Tunnel (cloudflared)
    "tunnel.mode": "off",            # off | token (routes managed in the Cloudflare dashboard) | api (automatic)
    "tunnel.location": "local",      # local | remote (cloudflared runs on another machine)
    "tunnel.remote_cidrs": [],       # remote: machines allowed to connect; empty keeps the listener closed
    "tunnel.token_sealed": None,     # token mode: tunnel token, sealed to the agent
    "tunnel.provider_id": None,      # api mode: Cloudflare DNS provider whose API token is used
    "tunnel.account_id": "",
    "tunnel.name": "sallyport",
    "tunnel.dns_replace": False,     # api mode: replace existing A/AAAA/CNAME records for tunnel hosts
    "tunnel.tunnel_id": "",          # written by the agent
    "tunnel.last_sync": None,        # written by the agent: {at, ok, messages}
    # Firewall
    "firewall.manage": True,
    "firewall.zone": "",
    # Self-updates from signed release tags
    "update.check": True,            # look for new releases twice a day
    "update.auto": False,            # install them automatically inside the window
    "update.window": "03:00-05:00",  # server local time
    "update.notify": True,           # announce new releases and results on the feeds webhook
    "update.last_check": None,       # written by the agent: {at, current, latest, available, error, notes}
    "update.notified": "",           # written by the agent: last release announced
    # Change tracking: the web UI bumps the generation on every change, the agent records each apply.
    "config.generation": 1,
    "config.applied_generation": 0,
    "config.applied_mux": False,
}

# Settings the web UI may never write directly (agent-owned).
AGENT_OWNED = {"config.applied_generation", "config.applied_mux", "tunnel.tunnel_id", "tunnel.last_sync",
               "update.last_check", "update.notified"}


def tunnel_service_url(values: Dict[str, Any]) -> str:
    """Where cloudflared must send traffic: loopback, or this server's LAN IP for a remote connector."""
    host = "127.0.0.1"
    if values.get("tunnel.location") == "remote":
        host = values.get("general.server_ip") or values.get("admin.listen_ip") or "SERVER-IP"
    return "http://" + v.fmt_hostport(host, paths.TUNNEL_PORT)


def tunnel_route_url(values: Dict[str, Any], tls_mode: str, force_https: bool) -> str:
    """Service URL for one host. A remote connector uses nginx's plain HTTP port unless that port
    only redirects to HTTPS or the multiplexer hides the connector's address from nginx."""
    url = tunnel_service_url(values)
    redirects = tls_mode == "terminate" and force_https
    if values.get("tunnel.location") != "remote" or values.get("mux.enabled") or redirects:
        return url
    return url.rsplit(":", 1)[0] + ":80"


def get_all(db: Session) -> Dict[str, Any]:
    from .db.models import Setting

    values = dict(DEFAULTS)
    for row in db.execute(select(Setting)).scalars():
        values[row.key] = row.value
    return values


def get(db: Session, key: str) -> Any:
    from .db.models import Setting

    row = db.get(Setting, key)
    if row is None:
        return DEFAULTS.get(key)
    return row.value


def put(db: Session, key: str, value: Any) -> None:
    from .db.models import Setting

    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value


def bump_generation(db: Session) -> int:
    """Mark configuration as changed (pending apply)."""
    gen = int(get(db, "config.generation") or 1) + 1
    put(db, "config.generation", gen)
    return gen
