import io
import json

from sallyport.mcp import defense, edge, hostops, protocol, server, traffic  # noqa: F401


def _serve(lines):
    srv = protocol.Server.__new__(protocol.Server)
    srv.name, srv.version, srv.instructions, srv.on_call = "sallyport", "test", "", None
    srv._out = io.BytesIO()
    for msg in lines:
        srv.handle(msg)
    return [json.loads(l) for l in srv._out.getvalue().splitlines()]


def test_handshake_and_list():
    out = _serve([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "nope"},
    ])
    assert out[0]["result"]["protocolVersion"] == "2025-06-18"
    tools = {t["name"]: t for t in out[1]["result"]["tools"]}
    assert len(tools) >= 45
    assert out[2]["error"]["code"] == -32601
    for t in tools.values():
        schema = t["inputSchema"]
        assert schema["type"] == "object"
        assert set(schema["required"]) <= set(schema["properties"])
        assert t["description"]
    assert tools["ban"]["annotations"]["destructiveHint"] is True
    assert tools["traffic_overview"]["annotations"]["readOnlyHint"] is True
    assert tools["top_values"]["inputSchema"]["properties"]["field"]["enum"][0] == "ip"


def test_call_validation():
    out = _serve([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ban", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ban", "arguments": {"cidr": "1.2.3.4", "bogus": 1}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "missing", "arguments": {}}},
    ])
    assert all(o["result"]["isError"] for o in out)
    assert "Missing" in out[0]["result"]["content"][0]["text"]
    assert "Unknown argument" in out[1]["result"]["content"][0]["text"]


def test_coerce_and_since():
    from sallyport.mcp.common import since_ts

    assert protocol._coerce("x", "5", int) == 5
    assert protocol._coerce("x", "true", bool) is True
    assert protocol._coerce("x", "a, b", protocol.List[str]) == ["a", "b"]
    assert since_ts("2h") < since_ts("1h")


def test_extra_rules_compile():
    assert traffic._COMPILED and all(rx.pattern for _, rx in traffic._COMPILED)


def test_ban_target_limits(monkeypatch):
    monkeypatch.setattr(defense, "_settings", lambda: {
        "admin.allowed_cidrs": ["192.168.1.0/24"], "autoban.exempt_cidrs": ["10.0.0.0/8"],
        "general.server_ip": "203.0.113.10", "tunnel.remote_cidrs": []})
    import pytest

    for bad in ("0.0.0.0/0", "192.168.1.5", "203.0.113.0/24", "10.1.2.3", "104.16.1.1"):
        with pytest.raises(protocol.ToolError):
            defense.check_ban_target(bad, False)
    assert defense.check_ban_target("10.1.2.3", True) == "10.1.2.3"
    assert defense.check_ban_target("198.51.100.7/32", False) == "198.51.100.7"
    with pytest.raises(protocol.ToolError):
        defense.check_ban_target("192.168.1.0/25", True)
