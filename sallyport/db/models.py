"""Database schema.

Two independent metadata sets, so traffic logs can live on a different PostgreSQL server:
  ConfigBase -> SALLYPORT_DB_URL
  LogBase    -> SALLYPORT_LOG_DB_URL
"""
from __future__ import annotations

import datetime as dt
from typing import Any, List, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

TS = DateTime(timezone=True)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class ConfigBase(DeclarativeBase):
    pass


class LogBase(DeclarativeBase):
    pass


# Auth


class User(ConfigBase):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin|operator|viewer
    totp_secret_enc: Mapped[Optional[str]] = mapped_column(Text)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    last_login_at: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    last_login_ip: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class UserSession(ConfigBase):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256(token)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    mfa_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[Any] = mapped_column(JSONB, default=dict)
    ip: Mapped[Optional[str]] = mapped_column(String(64))
    user_agent: Mapped[Optional[str]] = mapped_column(String(512))
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    last_seen_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[dt.datetime] = mapped_column(TS)

    user: Mapped[User] = relationship()


class AuditLog(ConfigBase):
    __tablename__ = "audit_log"
    # Agent and collector may INSERT but not SELECT here, so no RETURNING;
    # the id comes from nextval() through their USAGE grant on the sequence.
    __table_args__ = {"implicit_returning": False}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, index=True)
    user_id: Mapped[Optional[int]] = mapped_column(Integer)
    username: Mapped[Optional[str]] = mapped_column(String(64))
    ip: Mapped[Optional[str]] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[Optional[str]] = mapped_column(String(128))
    detail: Mapped[Any] = mapped_column(JSONB, default=dict)


class Setting(ConfigBase):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


# TLS


class DnsProvider(ConfigBase):
    __tablename__ = "dns_providers"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # cloudflare | route53
    # Sealed with the agent's public key: the web UI can write but never read it.
    credentials_sealed: Mapped[Optional[str]] = mapped_column(Text)
    hint: Mapped[Optional[str]] = mapped_column(String(128))
    propagation_seconds: Mapped[int] = mapped_column(Integer, default=30)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class Certificate(ConfigBase):
    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # acme_dns | acme_http | existing | selfsigned
    domains: Mapped[Any] = mapped_column(JSONB, default=list)
    dns_provider_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("dns_providers.id", ondelete="RESTRICT")
    )
    key_type: Mapped[str] = mapped_column(String(8), default="ecdsa")
    staging: Mapped[bool] = mapped_column(Boolean, default=False)
    cert_path: Mapped[Optional[str]] = mapped_column(String(512))
    key_path: Mapped[Optional[str]] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|valid|error|expired
    not_after: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    issuer: Mapped[Optional[str]] = mapped_column(String(255))
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    last_issued_at: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    auto_renew: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)

    dns_provider: Mapped[Optional[DnsProvider]] = relationship()


# Routing


class Upstream(ConfigBase):
    __tablename__ = "upstreams"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    protocol: Mapped[str] = mapped_column(String(8), default="http")  # http | https
    lb_method: Mapped[str] = mapped_column(String(16), default="round_robin")
    keepalive: Mapped[int] = mapped_column(Integer, default=16)
    tls_verify: Mapped[bool] = mapped_column(Boolean, default=False)
    tls_sni: Mapped[Optional[str]] = mapped_column(String(255))  # None = use $host
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)

    servers: Mapped[List["UpstreamServer"]] = relationship(
        back_populates="upstream", cascade="all, delete-orphan", order_by="UpstreamServer.id"
    )


class UpstreamServer(ConfigBase):
    __tablename__ = "upstream_servers"

    id: Mapped[int] = mapped_column(primary_key=True)
    upstream_id: Mapped[int] = mapped_column(ForeignKey("upstreams.id", ondelete="CASCADE"), index=True)
    address: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    weight: Mapped[int] = mapped_column(Integer, default=1)
    max_fails: Mapped[int] = mapped_column(Integer, default=3)
    fail_timeout: Mapped[int] = mapped_column(Integer, default=10)
    backup: Mapped[bool] = mapped_column(Boolean, default=False)
    down: Mapped[bool] = mapped_column(Boolean, default=False)

    upstream: Mapped[Upstream] = relationship(back_populates="servers")


class GeoPolicy(ConfigBase):
    __tablename__ = "geo_policies"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    mode: Mapped[str] = mapped_column(String(8), default="block")  # block | allow
    countries: Mapped[Any] = mapped_column(JSONB, default=list)
    action: Mapped[int] = mapped_column(Integer, default=403)  # 403 | 444
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class Host(ConfigBase):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    domains: Mapped[Any] = mapped_column(JSONB, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    tls_mode: Mapped[str] = mapped_column(String(16), default="terminate")  # terminate|passthrough|none
    certificate_id: Mapped[Optional[int]] = mapped_column(ForeignKey("certificates.id", ondelete="SET NULL"))
    force_https: Mapped[bool] = mapped_column(Boolean, default=True)
    hsts: Mapped[bool] = mapped_column(Boolean, default=True)
    passthrough_upstream_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("upstreams.id", ondelete="RESTRICT")
    )
    passthrough_proxy_protocol: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_cidrs: Mapped[Any] = mapped_column(JSONB, default=list)
    deny_cidrs: Mapped[Any] = mapped_column(JSONB, default=list)
    geo_mode: Mapped[str] = mapped_column(String(8), default="inherit")  # inherit|off|policy
    geo_policy_id: Mapped[Optional[int]] = mapped_column(ForeignKey("geo_policies.id", ondelete="SET NULL"))
    bot_block_scanners: Mapped[bool] = mapped_column(Boolean, default=True)
    bot_block_ai: Mapped[bool] = mapped_column(Boolean, default=False)
    bot_block_tools: Mapped[bool] = mapped_column(Boolean, default=False)
    bot_block_empty_ua: Mapped[bool] = mapped_column(Boolean, default=False)
    probe_shield: Mapped[bool] = mapped_column(Boolean, default=True)
    # Also serve this host on the loopback listener cloudflared (Cloudflare Tunnel) connects to.
    tunnel: Mapped[bool] = mapped_column(Boolean, default=False)
    tunnel_only: Mapped[bool] = mapped_column(Boolean, default=False)
    block_multipart: Mapped[bool] = mapped_column(Boolean, default=False)
    rate_limit_rps: Mapped[Optional[int]] = mapped_column(Integer)
    rate_limit_burst: Mapped[int] = mapped_column(Integer, default=50)
    security_headers: Mapped[bool] = mapped_column(Boolean, default=True)
    response_headers: Mapped[Any] = mapped_column(JSONB, default=dict)
    client_max_body_size: Mapped[Optional[str]] = mapped_column(String(16))
    # {enabled, unlock_path, key, cookie_name, cookie_value, cookie_domain, cookie_max_age, status, html}
    maintenance: Mapped[Any] = mapped_column(JSONB, default=dict)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)

    certificate: Mapped[Optional[Certificate]] = relationship()
    passthrough_upstream: Mapped[Optional[Upstream]] = relationship(foreign_keys=[passthrough_upstream_id])
    geo_policy: Mapped[Optional[GeoPolicy]] = relationship()
    locations: Mapped[List["Location"]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        order_by="[Location.sort_order, Location.id]",
    )


class Location(ConfigBase):
    __tablename__ = "locations"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(String(512), default="/")
    match_type: Mapped[str] = mapped_column(String(8), default="prefix")  # prefix|exact|regex|iregex
    action: Mapped[str] = mapped_column(String(8), default="proxy")  # proxy|redirect|return
    upstream_id: Mapped[Optional[int]] = mapped_column(ForeignKey("upstreams.id", ondelete="RESTRICT"))
    path_mode: Mapped[str] = mapped_column(String(8), default="keep")  # keep|strip|replace
    upstream_path: Mapped[Optional[str]] = mapped_column(String(512))
    upstream_host: Mapped[Optional[str]] = mapped_column(String(255))  # None = follow preserve_host
    redirect_url: Mapped[Optional[str]] = mapped_column(String(1024))
    redirect_code: Mapped[int] = mapped_column(Integer, default=301)
    return_code: Mapped[int] = mapped_column(Integer, default=404)
    return_body: Mapped[Optional[str]] = mapped_column(Text)
    websocket: Mapped[bool] = mapped_column(Boolean, default=True)
    preserve_host: Mapped[bool] = mapped_column(Boolean, default=True)
    connect_timeout: Mapped[int] = mapped_column(Integer, default=10)
    read_timeout: Mapped[int] = mapped_column(Integer, default=60)
    send_timeout: Mapped[int] = mapped_column(Integer, default=60)
    buffering: Mapped[bool] = mapped_column(Boolean, default=True)
    client_max_body_size: Mapped[Optional[str]] = mapped_column(String(16))
    request_headers: Mapped[Any] = mapped_column(JSONB, default=dict)
    response_headers: Mapped[Any] = mapped_column(JSONB, default=dict)
    allow_cidrs: Mapped[Any] = mapped_column(JSONB, default=list)
    maintenance_bypass: Mapped[bool] = mapped_column(Boolean, default=False)
    sort_order: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    host: Mapped[Host] = relationship(back_populates="locations")
    upstream: Mapped[Optional[Upstream]] = relationship()


class Stream(ConfigBase):
    """Layer-4 port forward (TCP/UDP)."""

    __tablename__ = "streams"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")  # tcp|udp|both
    listen_address: Mapped[str] = mapped_column(String(64), default="")
    listen_port: Mapped[int] = mapped_column(Integer)
    upstream_id: Mapped[int] = mapped_column(ForeignKey("upstreams.id", ondelete="RESTRICT"))
    proxy_timeout: Mapped[int] = mapped_column(Integer, default=600)
    connect_timeout: Mapped[int] = mapped_column(Integer, default=10)
    proxy_protocol: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_cidrs: Mapped[Any] = mapped_column(JSONB, default=list)
    geo_policy_id: Mapped[Optional[int]] = mapped_column(ForeignKey("geo_policies.id", ondelete="SET NULL"))
    open_firewall: Mapped[bool] = mapped_column(Boolean, default=True)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)

    upstream: Mapped[Upstream] = relationship()
    geo_policy: Mapped[Optional[GeoPolicy]] = relationship()


class Ban(ConfigBase):
    __tablename__ = "bans"

    id: Mapped[int] = mapped_column(primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    reason: Mapped[Optional[str]] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(8), default="manual")  # manual|auto
    created_by: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[Optional[dt.datetime]] = mapped_column(TS, index=True)
    hits: Mapped[int] = mapped_column(Integer, default=0)


# Agent bookkeeping


class Job(ConfigBase):
    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|success|failed
    ref_id: Mapped[Optional[int]] = mapped_column(Integer)
    requested_by: Mapped[Optional[str]] = mapped_column(String(64))
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, index=True)
    started_at: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    finished_at: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    output: Mapped[Optional[str]] = mapped_column(Text)


class ConfigRevision(ConfigBase):
    __tablename__ = "config_revisions"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(TS, default=utcnow, index=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))  # applied|failed|rolled_back
    generation: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    checksum: Mapped[Optional[str]] = mapped_column(String(64))
    files: Mapped[Any] = mapped_column(JSONB, default=dict)
    test_output: Mapped[Optional[str]] = mapped_column(Text)


# Traffic logs (log database)


class HttpRequest(LogBase):
    __tablename__ = "http_requests"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[dt.datetime] = mapped_column(TS)
    host: Mapped[Optional[str]] = mapped_column(String(255))
    route: Mapped[Optional[str]] = mapped_column(String(32))
    method: Mapped[Optional[str]] = mapped_column(String(16))
    scheme: Mapped[Optional[str]] = mapped_column(String(8))
    path: Mapped[Optional[str]] = mapped_column(String(2048))
    query: Mapped[Optional[str]] = mapped_column(String(2048))
    status: Mapped[int] = mapped_column(SmallInteger)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    request_time: Mapped[Optional[float]] = mapped_column(Float)
    upstream_addr: Mapped[Optional[str]] = mapped_column(String(255))
    upstream_status: Mapped[Optional[str]] = mapped_column(String(32))
    upstream_time: Mapped[Optional[float]] = mapped_column(Float)
    client_ip: Mapped[str] = mapped_column(INET)
    country: Mapped[Optional[str]] = mapped_column(String(2))
    region: Mapped[Optional[str]] = mapped_column(String(128))
    city: Mapped[Optional[str]] = mapped_column(String(128))
    latitude: Mapped[Optional[float]] = mapped_column(Float)
    longitude: Mapped[Optional[float]] = mapped_column(Float)
    asn: Mapped[Optional[int]] = mapped_column(Integer)
    as_org: Mapped[Optional[str]] = mapped_column(String(255))
    user_agent: Mapped[Optional[str]] = mapped_column(String(1024))
    browser: Mapped[Optional[str]] = mapped_column(String(64))
    browser_version: Mapped[Optional[str]] = mapped_column(String(32))
    os: Mapped[Optional[str]] = mapped_column(String(64))
    os_version: Mapped[Optional[str]] = mapped_column(String(32))
    device_type: Mapped[Optional[str]] = mapped_column(String(16))
    device_brand: Mapped[Optional[str]] = mapped_column(String(64))
    device_model: Mapped[Optional[str]] = mapped_column(String(64))
    is_bot: Mapped[bool] = mapped_column(Boolean, default=False)
    bot_name: Mapped[Optional[str]] = mapped_column(String(64))
    bot_category: Mapped[Optional[str]] = mapped_column(String(32))
    bot_score: Mapped[int] = mapped_column(SmallInteger, default=0)
    referer: Mapped[Optional[str]] = mapped_column(String(1024))
    referer_host: Mapped[Optional[str]] = mapped_column(String(255))
    accept_language: Mapped[Optional[str]] = mapped_column(String(32))
    tls_protocol: Mapped[Optional[str]] = mapped_column(String(16))
    http_version: Mapped[Optional[str]] = mapped_column(String(16))
    blocked: Mapped[Optional[str]] = mapped_column(String(16))
    request_id: Mapped[Optional[str]] = mapped_column(String(32))
    via: Mapped[Optional[str]] = mapped_column(String(16))  # None = direct, "tunnel" = Cloudflare Tunnel
    rule: Mapped[Optional[str]] = mapped_column(String(48))  # exploit rule the request matched

    __table_args__ = (
        Index("ix_http_requests_ts", "ts"),
        Index("ix_http_requests_host_ts", "host", "ts"),
        Index("ix_http_requests_ip_ts", "client_ip", "ts"),
        Index("ix_http_requests_rule_ts", "rule", "ts", postgresql_where=text("rule IS NOT NULL")),
    )


class StreamSession(LogBase):
    __tablename__ = "stream_sessions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[dt.datetime] = mapped_column(TS)
    route: Mapped[Optional[str]] = mapped_column(String(32))
    protocol: Mapped[Optional[str]] = mapped_column(String(8))
    listen_port: Mapped[Optional[int]] = mapped_column(Integer)
    client_ip: Mapped[str] = mapped_column(INET)
    country: Mapped[Optional[str]] = mapped_column(String(2))
    asn: Mapped[Optional[int]] = mapped_column(Integer)
    as_org: Mapped[Optional[str]] = mapped_column(String(255))
    status: Mapped[int] = mapped_column(SmallInteger)
    bytes_in: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, default=0)
    session_time: Mapped[Optional[float]] = mapped_column(Float)
    upstream_addr: Mapped[Optional[str]] = mapped_column(String(255))
    sni: Mapped[Optional[str]] = mapped_column(String(255))

    __table_args__ = (
        Index("ix_stream_sessions_ts", "ts"),
        Index("ix_stream_sessions_ip_ts", "client_ip", "ts"),
    )


class IpIntel(LogBase):
    """Per-IP cache of reverse DNS and bot verification results."""

    __tablename__ = "ip_intel"

    ip: Mapped[str] = mapped_column(INET, primary_key=True)
    rdns: Mapped[Optional[str]] = mapped_column(String(255))
    rdns_checked_at: Mapped[Optional[dt.datetime]] = mapped_column(TS)
    verified_bot: Mapped[Optional[str]] = mapped_column(String(64))
    fake_bot: Mapped[Optional[str]] = mapped_column(String(64))
    first_seen: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
    last_seen: Mapped[dt.datetime] = mapped_column(TS, default=utcnow)
