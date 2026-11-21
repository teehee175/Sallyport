import base64
import json

import pytest

from sallyport.agent import tunnel

TID = "11111111-2222-3333-4444-555555555555"
TARGET = f"{TID}.cfargotunnel.com"


class FakeResponse:
    def __init__(self, body, status=200):
        self.body, self.status_code, self.headers = body, status, {"content-type": "application/json"}

    def json(self):
        return self.body


class FakeCloudflare:
    """Just enough of the Cloudflare v4 API for tunnels and DNS records."""

    def __init__(self, records, tunnels=None):
        self.zones = [{"id": "z1", "name": "example.com"}, {"id": "z2", "name": "shop.example.com"}]
        self.records = records  # list of dicts with zone
        self.tunnels = tunnels or []
        self.calls = []
        self.next_id = 100

    def ok(self, result, info=None):
        body = {"success": True, "result": result}
        if info:
            body["result_info"] = info
        return FakeResponse(body)

    def request(self, method, url, headers=None, params=None, json=None, timeout=None):
        path = url.replace(tunnel.API, "")
        self.calls.append((method, path, params, json))
        parts = path.strip("/").split("/")
        if path == "/zones":
            return self.ok(self.zones, {"total_pages": 1})
        if parts[0] == "zones" and parts[2] == "dns_records":
            zid = parts[1]
            if method == "GET":
                recs = [r for r in self.records if r["zone"] == zid]
                if params and "name" in params:
                    recs = [r for r in recs if r["name"] == params["name"]]
                if params and "content" in params:
                    recs = [r for r in recs if r["content"] == params["content"] and r["type"] == params["type"]]
                return self.ok(recs)
            if method == "POST":
                rec = dict(json, id=str(self.next_id), zone=zid)
                self.next_id += 1
                self.records.append(rec)
                return self.ok(rec)
            if method == "DELETE":
                self.records = [r for r in self.records if r["id"] != parts[3]]
                return self.ok({"id": parts[3]})
            if method == "PATCH":
                for r in self.records:
                    if r["id"] == parts[3]:
                        r.update(json)
                return self.ok({})
        if parts[0] == "accounts" and parts[2] == "cfd_tunnel":
            if method == "GET" and len(parts) == 3:
                return self.ok([t for t in self.tunnels if t["name"] == params["name"]])
            if method == "POST":
                t = {"id": TID, "name": json["name"], "remote_config": True}
                self.tunnels.append(t)
                return self.ok(t)
            if method == "GET" and len(parts) == 4:
                hit = [t for t in self.tunnels if t["id"] == parts[3]]
                return self.ok(hit[0]) if hit else FakeResponse({"success": False, "errors": [{"code": 1003, "message": "not found"}]}, 404)
        raise AssertionError(f"unexpected call {method} {path}")


def cf_with(fake):
    return tunnel.Cloudflare({"api_token": "x"}, session=fake)


def test_ingress_order_and_catch_all():
    rules = tunnel.ingress(["*.example.com", "app.example.com"])
    assert [r.get("hostname") for r in rules] == ["app.example.com", "*.example.com", None]
    assert rules[0]["service"] == "http://127.0.0.1:10480"
    assert rules[-1] == {"service": "http_status:404"}


def test_ingress_targets_lan_ip_for_remote_connector():
    from sallyport import settings
    url = settings.tunnel_service_url({"tunnel.location": "remote", "general.server_ip": "192.168.1.10"})
    assert url == "http://192.168.1.10:10480"
    assert tunnel.ingress(["app.example.com"], url)[0]["service"] == url


def test_route_url_uses_port_80_only_where_a_remote_connector_can():
    from sallyport import settings
    remote = {"tunnel.location": "remote", "general.server_ip": "192.168.1.10"}
    assert settings.tunnel_route_url(remote, "none", False) == "http://192.168.1.10:80"
    assert settings.tunnel_route_url(remote, "none", True) == "http://192.168.1.10:80"
    assert settings.tunnel_route_url(remote, "terminate", False) == "http://192.168.1.10:80"
    assert settings.tunnel_route_url(remote, "terminate", True) == "http://192.168.1.10:10480"
    assert settings.tunnel_route_url({**remote, "mux.enabled": True}, "none", False) == "http://192.168.1.10:10480"
    assert settings.tunnel_route_url({"tunnel.location": "local"}, "none", False) == "http://127.0.0.1:10480"
    v6 = {"tunnel.location": "remote", "general.server_ip": "2001:db8::10"}
    assert settings.tunnel_route_url(v6, "none", False) == "http://[2001:db8::10]:80"


def test_ingress_gives_each_host_its_own_target():
    rules = tunnel.ingress(["a.example.com", "b.example.com"], per_host={"a.example.com": "http://192.168.1.10:80"})
    assert rules[0]["service"] == "http://192.168.1.10:80"
    assert rules[1]["service"] == tunnel.SERVICE


def test_zone_matching_prefers_longest_suffix():
    zones = [{"id": "z1", "name": "example.com"}, {"id": "z2", "name": "shop.example.com"}]
    assert tunnel._zone_for("a.shop.example.com", zones)["id"] == "z2"
    assert tunnel._zone_for("*.example.com", zones)["id"] == "z1"
    assert tunnel._zone_for("example.org", zones) is None


def test_sync_dns_creates_keeps_and_respects_existing_records():
    fake = FakeCloudflare([
        {"id": "1", "zone": "z1", "type": "A", "name": "old.example.com", "content": "203.0.113.5", "proxied": False},
        {"id": "2", "zone": "z1", "type": "CNAME", "name": "ok.example.com", "content": TARGET, "proxied": True},
        {"id": "3", "zone": "z1", "type": "CNAME", "name": "gone.example.com", "content": TARGET, "proxied": True,
         "comment": tunnel.DNS_COMMENT},
        {"id": "4", "zone": "z1", "type": "CNAME", "name": "manual.example.com", "content": TARGET, "proxied": True},
    ])
    logs = []
    warnings = tunnel.sync_dns(cf_with(fake), TID, ["new.example.com", "ok.example.com", "old.example.com",
                                                     "x.example.org"], replace=False, log_fn=logs.append)
    names = {r["name"]: r for r in fake.records}
    assert names["new.example.com"]["content"] == TARGET and names["new.example.com"]["proxied"] is True
    assert names["old.example.com"]["type"] == "A"            # not replaced without permission
    assert "gone.example.com" not in names                    # our stale record removed
    assert "manual.example.com" in names                      # hand-made record left alone
    assert any("old.example.com" in w and "left existing" in w for w in warnings)
    assert any("x.example.org" in w and "no Cloudflare zone" in w for w in warnings)


def test_sync_dns_replaces_when_allowed():
    fake = FakeCloudflare([{"id": "1", "zone": "z1", "type": "A", "name": "old.example.com",
                            "content": "203.0.113.5", "proxied": False}])
    tunnel.sync_dns(cf_with(fake), TID, ["old.example.com"], replace=True, log_fn=lambda m: None)
    recs = [r for r in fake.records if r["name"] == "old.example.com"]
    assert len(recs) == 1 and recs[0]["type"] == "CNAME" and recs[0]["content"] == TARGET


def test_ensure_tunnel_creates_then_reuses():
    fake = FakeCloudflare([])
    tid = tunnel.ensure_tunnel(cf_with(fake), "acct", "sallyport", "", lambda m: None)
    assert tid == TID
    assert any(c[0] == "POST" and c[3] == {"name": "sallyport", "config_src": "cloudflare"} for c in fake.calls)
    assert tunnel.ensure_tunnel(cf_with(fake), "acct", "sallyport", TID, lambda m: None) == TID


def test_locally_managed_tunnel_is_refused():
    fake = FakeCloudflare([], tunnels=[{"id": "abc", "name": "sallyport", "remote_config": False}])
    with pytest.raises(tunnel.TunnelError, match="locally managed"):
        tunnel.ensure_tunnel(cf_with(fake), "acct", "sallyport", "", lambda m: None)


def test_token_parsing():
    token = base64.b64encode(json.dumps({"a": "acct", "t": TID, "s": "secret"}).encode()).decode().rstrip("=")
    assert tunnel.token_tunnel_id(token) == TID
    with pytest.raises(tunnel.TunnelError):
        tunnel.token_tunnel_id("cloudflared service install abc")
