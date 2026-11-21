"""Lightweight stand-ins for ORM rows (the renderer only reads attributes)."""
from types import SimpleNamespace as NS


def server(address, port, **kw):
    d = dict(address=address, port=port, weight=1, max_fails=3, fail_timeout=10, backup=False, down=False)
    d.update(kw)
    return NS(**d)


def upstream(id, name, servers, **kw):
    d = dict(id=id, name=name, protocol="http", lb_method="round_robin", keepalive=16,
             tls_verify=False, tls_sni=None, servers=servers)
    d.update(kw)
    return NS(**d)


def location(id, path="/", **kw):
    d = dict(id=id, path=path, match_type="prefix", action="proxy", upstream_id=1, path_mode="keep",
             upstream_path=None, upstream_host=None, redirect_url=None, redirect_code=301, return_code=404,
             return_body=None,
             websocket=True, preserve_host=True, connect_timeout=10, read_timeout=60, send_timeout=60,
             buffering=True, client_max_body_size=None, request_headers={}, response_headers={},
             allow_cidrs=[], maintenance_bypass=False, sort_order=100, enabled=True)
    d.update(kw)
    return NS(**d)


def host(id, name, domains, locations, **kw):
    d = dict(id=id, name=name, domains=domains, enabled=True, tls_mode="terminate", certificate_id=None,
             force_https=True, hsts=True, passthrough_upstream_id=None, passthrough_proxy_protocol=False,
             allow_cidrs=[], deny_cidrs=[], geo_mode="inherit", geo_policy_id=None,
             bot_block_scanners=True, bot_block_ai=False, bot_block_tools=False, bot_block_empty_ua=False,
             probe_shield=True, block_multipart=False, tunnel=False, tunnel_only=False, rate_limit_rps=None,
             rate_limit_burst=50,
             security_headers=True,
             response_headers={}, client_max_body_size=None, maintenance={}, locations=locations)
    d.update(kw)
    return NS(**d)


def stream(id, name, port, upstream_id, **kw):
    d = dict(id=id, name=name, enabled=True, protocol="tcp", listen_address="", listen_port=port,
             upstream_id=upstream_id, proxy_timeout=600, connect_timeout=10, proxy_protocol=False,
             allow_cidrs=[], geo_policy_id=None, open_firewall=True)
    d.update(kw)
    return NS(**d)


def cert(id, name, kind="existing", **kw):
    d = dict(id=id, name=name, kind=kind, cert_path=None, key_path=None, domains=[])
    d.update(kw)
    return NS(**d)


def geo_policy(id, name, mode, countries, action=403):
    return NS(id=id, name=name, mode=mode, countries=countries, action=action)
