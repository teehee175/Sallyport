import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sallyport import paths, security
from sallyport.nginx.render import RenderInput, render
from tests import factories as f

NGINX = shutil.which("nginx") or "/usr/sbin/nginx"


@pytest.fixture(scope="module")
def certs():
    paths.SSL_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("fallback", "admin", "site"):
        security.make_self_signed(paths.SSL_DIR / f"{name}.crt", paths.SSL_DIR / f"{name}.key", name,
                                  dns_names=["example.test"])
    c = f.cert(1, "site", cert_path=str(paths.SSL_DIR / "site.crt"), key_path=str(paths.SSL_DIR / "site.key"))
    live = paths.SSL_DIR / "live"
    live.mkdir(exist_ok=True)
    for ext, target in (("crt", c.cert_path), ("key", c.key_path)):
        link = live / f"cert-1.{ext}"
        if not link.exists():
            link.symlink_to(target)
    return {1: c}


def scenario(certs, mux=False):
    k8s = f.upstream(1, "k8s-ingress", [f.server("192.168.20.11", 80), f.server("192.168.20.12", 80, backup=True)])
    api = f.upstream(2, "api", [f.server("192.168.20.13", 8443)], protocol="https", tls_verify=False)
    game = f.upstream(3, "game", [f.server("192.168.30.10", 27016)])
    tlsbox = f.upstream(4, "tls-box", [f.server("192.168.30.20", 443)])
    hosts = [
        f.host(1, "app", ["app.example.com", "www.example.com"], [
            f.location(1, "/", upstream_id=1, maintenance_bypass=False),
            f.location(2, "/api/", upstream_id=2, path_mode="strip", maintenance_bypass=True,
                       request_headers={"X-Env": "prod"}, response_headers={"Cache-Control": "no-store"}),
            f.location(3, r"^/static/.*\.(css|js)$", match_type="regex", upstream_id=1),
            f.location(4, "/old", match_type="exact", action="redirect", redirect_url="https://new.example.com$request_uri"),
            f.location(5, "/teapot", match_type="exact", action="return", return_code=418, return_body='I\'m a "teapot" $5'),
            f.location(6, "/internal/", upstream_id=1, allow_cidrs=["10.0.0.0/8"]),
        ], certificate_id=1, rate_limit_rps=20, geo_mode="policy", geo_policy_id=1,
            maintenance={"enabled": True, "unlock_path": "/__unlock", "key": "This-Is-A-Long-Key-2026",
                         "cookie_name": "maint", "cookie_value": "unlocked-v1",
                         "cookie_domain": ".example.com", "status": 200,
                         "html": "<html><body>Back soon. Price: $5 \"quoted\"\n<script>\n// comment\nx=1;\n</script></body></html>"}),
        f.host(2, "k8s-multi", ["a.example.net", "*.b.example.net"], [f.location(7, "/", upstream_id=1)],
               certificate_id=None, deny_cidrs=["203.0.113.0/24"], bot_block_ai=True, bot_block_tools=True),
        f.host(3, "plain", ["plain.example.org"], [f.location(8, "/", upstream_id=1, websocket=False, buffering=False)],
               tls_mode="none", block_multipart=True),
        f.host(5, "renamed", ["wiki.example.net"],
               [f.location(9, "/", upstream_id=1, upstream_host="wiki.lan.example.org")], tls_mode="none"),
    ]
    if mux:
        hosts.append(f.host(4, "passthrough", ["secure.example.io"], [], tls_mode="passthrough",
                            passthrough_upstream_id=4))
    streams = [
        f.stream(1, "game", 27015, 3, protocol="both", geo_policy_id=2),
        f.stream(2, "ssh-jump", 2222, 3, allow_cidrs=["192.168.1.0/24"]),
    ]
    geo = {1: f.geo_policy(1, "block-some", "block", ["CN", "RU"]),
           2: f.geo_policy(2, "au-only", "allow", ["AU"], action=444)}

    def v4(cc):
        return {"CN": ["1.0.1.0-1.0.3.255"], "RU": ["2.60.0.0-2.63.255.255"], "AU": ["1.0.0.0-1.0.0.255"]}[cc]

    def v6(cc):
        return {"CN": ["2400:da00::/32"], "RU": [], "AU": ["2001:44b8::/32"]}[cc]

    return RenderInput(
        settings={"admin.allowed_cidrs": ["192.168.1.0/24", "192.168.20.50"], "admin.listen_ip": "127.0.0.1",
                  "admin.port": 8443, "mux.enabled": mux, "admin.fqdn": "proxy.example.com",
                  "geo.ipv6": mux},
        hosts=hosts, streams=streams, upstreams={1: k8s, 2: api, 3: game, 4: tlsbox},
        certificates=certs, geo_policies=geo, bans=["198.51.100.7", "192.0.2.0/24", "2001:db8::/32"],
        proxy_secret="s3cr3t-proxy", generation=7, geo_v4=v4, geo_v6=v6,
    )


def write_tree(files, root: Path) -> Path:
    if root.exists():
        shutil.rmtree(root)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return root / "nginx.conf"


def nginx_test(conf: Path):
    paths.NGINX_LOG_DIR.mkdir(parents=True, exist_ok=True)
    return subprocess.run([NGINX, "-t", "-c", str(conf)], capture_output=True, text=True)


@pytest.mark.parametrize("mux", [False, True])
def test_render_validates_with_nginx(certs, mux, tmp_path):
    res = render(scenario(certs, mux=mux))
    conf = write_tree(res.files, tmp_path / "staging")
    if not os.path.exists(NGINX) or os.geteuid() != 0:
        pytest.skip("nginx -t needs root and nginx")
    out = nginx_test(conf)
    assert out.returncode == 0, out.stderr + "\n\n" + "\n".join(f"== {k}\n{v}" for k, v in res.files.items())


def test_render_contents(certs):
    res = render(scenario(certs))
    host = res.files["sallyport/http/50-host-1.conf"]
    assert "proxy_pass http://sp_up_1;" in host
    assert "proxy_pass https://sp_up_2/;" in host  # strip prefix
    assert 'location ~ "^/static/.*\\\\.(css|js)$"' in host
    assert "${sp_dollar}5" in host  # literal $ in return body
    assert "\\n// comment\\nx=1;" in host  # newlines preserved (escaped) so inline JS survives
    assert "if ($sp_geo_p1)" in host
    assert "limit_req zone=sp_h1" in host
    assert "deny all;" in host
    # Host 2 has no certificate -> fallback + warning
    assert any("no certificate selected" in w for w in res.warnings)
    bans = res.files["sallyport/http/20-bans.conf"]
    assert "198.51.100.7 1;" in bans and "2001:db8::/32 1;" in bans
    stream = res.files["sallyport/stream/50-stream-1.conf"]
    assert "listen 27015 udp;" in stream and "listen [::]:27015;" in stream
    assert "$sp_starget_1" in stream
    assert (27015, "udp") in res.firewall_ports
    assert (2222, "tcp") in res.bind_ports
    catchall = res.files["sallyport/http/30-catchall.conf"]
    assert "ssl_reject_handshake on;" in catchall
    assert "ssl/live/cert-1.crt" in host
    assert "listen 443 ssl http2 default_server;" in catchall


def test_passthrough_requires_mux(certs):
    inp = scenario(certs, mux=False)
    from tests.factories import host

    inp.hosts.append(host(9, "pt", ["pt.example.io"], [], tls_mode="passthrough", passthrough_upstream_id=4))
    res = render(inp)
    assert "sallyport/http/50-host-9.conf" not in res.files
    assert any("passthrough needs the SNI multiplexer" in w for w in res.warnings)


def test_mux_routes_passthrough(certs):
    res = render(scenario(certs, mux=True))
    mux = res.files["sallyport/stream/10-mux.conf"]
    assert "secure.example.io 127.0.0.1:10450;" in mux
    assert "proxy_protocol on;" in mux
    host = res.files["sallyport/http/50-host-1.conf"]
    assert "listen 127.0.0.1:10443 ssl http2 proxy_protocol;" in host


def test_injection_is_neutralised(certs):
    inp = scenario(certs)
    evil = f.host(20, "evil", ["evil.example.com"], [
        f.location(30, "/x", action="return", return_body='"; } server { listen 9999; } #'),
        f.location(31, "/y;evil", upstream_id=1),
    ], response_headers={"X-Test": 'a"; add_header Evil 1'})
    inp.hosts.append(evil)
    res = render(inp)
    out = res.files["sallyport/http/50-host-20.conf"]
    assert "listen 9999" not in out.replace('\\"; } server { listen 9999; } #', "")
    assert "/y;evil" not in out
    assert any("location /y;evil" in w for w in res.warnings)


def test_custom_host_sent_upstream(certs):
    inp = scenario(certs)
    inp.upstreams[5] = f.upstream(5, "pinned", [f.server("192.168.20.14", 443)], protocol="https", tls_sni="pinned.example.org")
    inp.hosts += [
        f.host(21, "tls", ["tls.example.net"], [f.location(40, "/", upstream_id=2, upstream_host="tls.lan.example.org")],
               tls_mode="none"),
        f.host(22, "sni", ["sni.example.net"], [f.location(41, "/", upstream_id=5, upstream_host="sni.lan.example.org")],
               tls_mode="none"),
        f.host(23, "evil", ["evil.example.net"],
               [f.location(42, "/", upstream_id=1, upstream_host='x"; } server { listen 9999; } #')], tls_mode="none"),
    ]
    res = render(inp)
    plain = res.files["sallyport/http/50-host-5.conf"]
    assert 'proxy_set_header Host "wiki.lan.example.org";' in plain
    assert r"proxy_redirect ~*^https?://wiki\.lan\.example\.org(?::[0-9]+)?(/.*)?$ $sp_xfp://$host$1;" in plain
    assert "proxy_cookie_domain wiki.lan.example.org $host;" in plain
    assert "proxy_set_header X-Forwarded-Host $host;" in plain
    assert "proxy_ssl_name tls.lan.example.org;" in res.files["sallyport/http/50-host-21.conf"]
    assert "proxy_ssl_name pinned.example.org;" in res.files["sallyport/http/50-host-22.conf"]
    evil = res.files["sallyport/http/50-host-23.conf"]
    assert "listen 9999" not in evil and 'proxy_set_header Host "$host";' in evil
    assert any("Invalid hostname" in w for w in res.warnings)


def test_tls_upstream_skips_keepalive(certs):
    inp = scenario(certs)
    inp.upstreams[1].keepalive = 16
    inp.upstreams[2].keepalive = 16
    pools = render(inp).files["sallyport/http/45-upstreams.conf"]
    assert pools.count("keepalive 16;") == 1
    assert pools.index("keepalive 16;") < pools.index("upstream sp_up_2")


def test_tunnel_only_refuses_direct_requests(certs):
    guard = 'if ($sp_tunnelled = 0) { set $sp_block "direct"; return 444; }'
    inp = scenario(certs)
    inp.hosts[0].tunnel_only = True     # no tunnel on this host: must stay reachable
    assert guard not in render(inp).files["sallyport/http/50-host-1.conf"]
    inp.settings["tunnel.mode"] = "token"
    inp.hosts[0].tunnel = True
    host = render(inp).files["sallyport/http/50-host-1.conf"]
    assert host.count(guard) == 3       # TLS server, HTTP redirect server, tunnel listener
    assert host.index(guard) < host.index("location /")


@pytest.mark.parametrize("mux", [False, True])
def test_tunnel_listener(certs, mux, tmp_path):
    inp = scenario(certs, mux=mux)
    inp.settings["tunnel.mode"] = "token"
    inp.hosts[0].tunnel = True          # app.example.com (terminate)
    inp.hosts[0].tunnel_only = True
    inp.hosts[2].tunnel = True          # plain.example.org (http only)
    res = render(inp)
    host = res.files["sallyport/http/50-host-1.conf"]
    tunnel_block = host[host.index("listen 127.0.0.1:10480;"):]
    assert "real_ip_header CF-Connecting-IP;" in tunnel_block
    assert "set_real_ip_from 127.0.0.1;" in tunnel_block
    assert "return 301 https" not in tunnel_block          # Cloudflare handles HTTPS redirects
    assert "X-Forwarded-Proto $sp_xfp" in host
    assert "listen 127.0.0.1:10480 default_server;" in res.files["sallyport/http/30-catchall.conf"]
    assert '"via":"$sp_via"' in res.files["sallyport/http/00-base.conf"]
    assert (10480, "tcp") in res.bind_ports
    assert res.tunnel_domains == ["app.example.com", "www.example.com", "plain.example.org"]
    conf = write_tree(res.files, tmp_path / "staging")
    if os.path.exists(NGINX) and os.geteuid() == 0:
        out = nginx_test(conf)
        assert out.returncode == 0, out.stderr


def test_tunnel_flag_without_tunnel_mode_warns(certs):
    inp = scenario(certs)
    inp.hosts[0].tunnel = True
    res = render(inp)
    assert "10480" not in res.files["sallyport/http/50-host-1.conf"]
    assert any("tunnel is off" in w for w in res.warnings)


def test_tunnel_remote_connector(certs, tmp_path):
    inp = scenario(certs)
    inp.settings.update({"tunnel.mode": "token", "tunnel.location": "remote", "general.server_ip": "127.0.0.1",
                         "tunnel.remote_cidrs": ["127.0.0.2", "192.168.20.0/24"]})
    inp.hosts[0].tunnel = True
    res = render(inp)
    host = res.files["sallyport/http/50-host-1.conf"]
    block = host[host.index("listen 127.0.0.1:10480;"):]
    assert "set_real_ip_from 192.168.20.0/24;" in block
    assert 'if ($sp_tunnel_peer = 0)' in block
    assert "geo $realip_remote_addr $sp_tunnel_peer" in res.files["sallyport/http/00-base.conf"]
    assert res.tunnel_peers == ["127.0.0.2", "192.168.20.0/24"]
    conf = write_tree(res.files, tmp_path / "staging")
    if os.path.exists(NGINX) and os.geteuid() == 0:
        out = nginx_test(conf)
        assert out.returncode == 0, out.stderr


@pytest.mark.parametrize("cidrs", [[], ["10.0.0.0/8"]])
def test_tunnel_remote_stays_closed_without_safe_connectors(certs, cidrs):
    inp = scenario(certs)
    inp.settings.update({"tunnel.mode": "token", "tunnel.location": "remote", "general.server_ip": "192.168.1.10",
                         "tunnel.remote_cidrs": cidrs})
    inp.hosts[0].tunnel = True
    res = render(inp)
    assert "10480" not in res.files["sallyport/http/50-host-1.conf"]
    assert "10480 default_server" not in res.files["sallyport/http/30-catchall.conf"]
    assert (10480, "tcp") not in res.bind_ports
    assert any("listener left closed" in w for w in res.warnings)
