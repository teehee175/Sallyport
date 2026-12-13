"""Upstream blocking (FortiGate address group, Cloudflare IP access rules) and IP reputation."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any, Dict, List, Literal, Optional, Tuple

import requests
import urllib3

from .. import db, geo
from .. import settings as settings_mod
from . import config
from .common import audit, ip as parse_ip, ip_or_net, one, since_ts
from .protocol import ToolError, tool

TIMEOUT = 15


def _fgt() -> Tuple[requests.Session, str]:
    url, tok = config.get("FORTIGATE_URL"), config.secret("FORTIGATE_API_TOKEN")
    if not url or not tok:
        raise ToolError("FortiGate not configured: set FORTIGATE_URL and FORTIGATE_API_TOKEN in /etc/sallyport/mcp.env")
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {tok}"
    s.verify = config.flag("FORTIGATE_VERIFY_TLS")
    if not s.verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s.params = {"vdom": config.get("FORTIGATE_VDOM")}
    return s, url.rstrip("/") + "/api/v2/cmdb/firewall"


def _fgt_names(net: Any) -> Tuple[str, str, str, str]:
    v6 = net.version == 6
    name = (config.get("FORTIGATE_ADDRESS_PREFIX") + str(net).replace(":", "_").replace("/", "_"))[:79]
    grp = config.get("FORTIGATE_ADDRGRP") + ("-V6" if v6 else "")
    return ("address6" if v6 else "address"), ("addrgrp6" if v6 else "addrgrp"), name, grp


def _fgt_block(net: Any, reason: str) -> Dict[str, Any]:
    s, base = _fgt()
    addr_ep, grp_ep, name, grp = _fgt_names(net)
    body: Dict[str, Any] = {"name": name, "comment": reason[:255]}
    body.update({"ip6": str(net)} if net.version == 6 else {"subnet": f"{net.network_address} {net.netmask}"})
    r = s.post(f"{base}/{addr_ep}", json=body, timeout=TIMEOUT)
    if not r.ok:
        try:
            exists = r.json().get("error") == -5
        except ValueError:
            exists = False
        if not exists:
            raise ToolError(f"FortiGate address create failed: {r.status_code} {r.text[:300]}")
    g = s.get(f"{base}/{grp_ep}/{grp}", timeout=TIMEOUT)
    if g.status_code == 404:
        s.post(f"{base}/{grp_ep}", json={"name": grp, "member": [{"name": name}], "comment": "Sallyport MCP blocklist"},
               timeout=TIMEOUT).raise_for_status()
        return {"ok": True, "address": name, "group": grp, "group_created": True,
                "note": f"Reference {grp} in a deny policy on the WAN interface for it to take effect"}
    g.raise_for_status()
    members = g.json()["results"][0].get("member", [])
    if not any(m["name"] == name for m in members):
        s.put(f"{base}/{grp_ep}/{grp}", json={"member": members + [{"name": name}]}, timeout=TIMEOUT).raise_for_status()
    return {"ok": True, "address": name, "group": grp}


def _fgt_unblock(net: Any) -> Dict[str, Any]:
    s, base = _fgt()
    addr_ep, grp_ep, name, grp = _fgt_names(net)
    g = s.get(f"{base}/{grp_ep}/{grp}", timeout=TIMEOUT)
    if g.ok:
        members = [m for m in g.json()["results"][0].get("member", []) if m["name"] != name]
        if not members:
            raise ToolError(f"{name} is the last member of {grp}; FortiGate groups cannot be empty. Add another or "
                            f"remove the group in FortiOS")
        s.put(f"{base}/{grp_ep}/{grp}", json={"member": members}, timeout=TIMEOUT).raise_for_status()
    r = s.delete(f"{base}/{addr_ep}/{name}", timeout=TIMEOUT)
    return {"ok": r.ok or r.status_code == 404, "address": name, "group": grp}


def _cf() -> Tuple[Dict[str, str], str]:
    tok = config.secret("CLOUDFLARE_API_TOKEN")
    acct, zone = config.get("CLOUDFLARE_ACCOUNT_ID"), config.get("CLOUDFLARE_ZONE_ID")
    if not tok or not (acct or zone):
        raise ToolError("Cloudflare not configured: set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID (or ZONE_ID) "
                        "in /etc/sallyport/mcp.env")
    scope = f"accounts/{acct}" if acct else f"zones/{zone}"
    return ({"Authorization": f"Bearer {tok}"},
            f"https://api.cloudflare.com/client/v4/{scope}/firewall/access_rules/rules")


def _cf_cfg(net: Any) -> Dict[str, str]:
    if net.num_addresses == 1:
        return {"target": "ip6" if net.version == 6 else "ip", "value": str(net.network_address)}
    return {"target": "ip_range", "value": str(net)}


def _cf_block(net: Any, reason: str) -> Dict[str, Any]:
    h, url = _cf()
    r = requests.post(url, headers=h, timeout=TIMEOUT,
                      json={"mode": "block", "configuration": _cf_cfg(net), "notes": f"Sallyport MCP: {reason}"[:500]})
    data = r.json()
    if not data.get("success"):
        errs = data.get("errors") or []
        if any("duplicate" in str(e.get("message", "")).lower() for e in errs):
            return {"ok": True, "note": "already blocked"}
        raise ToolError(f"Cloudflare: {errs}")
    return {"ok": True, "rule_id": data["result"]["id"]}


def _cf_unblock(net: Any) -> Dict[str, Any]:
    h, url = _cf()
    cfg = _cf_cfg(net)
    r = requests.get(url, headers=h, timeout=TIMEOUT,
                     params={"configuration.target": cfg["target"], "configuration.value": cfg["value"]})
    ids = [x["id"] for x in r.json().get("result") or []]
    for rid in ids:
        requests.delete(f"{url}/{rid}", headers=h, timeout=TIMEOUT).raise_for_status()
    return {"ok": True, "removed_rules": ids}


def block(target: str, cidr: str, reason: str) -> Dict[str, Any]:
    net = ip_or_net(cidr)
    fn = {"fortigate": _fgt_block, "cloudflare": _cf_block}.get(target)
    if fn is None:
        raise ToolError(f"Unknown edge target {target} (fortigate, cloudflare)")
    res = fn(net, reason)
    audit("mcp.edge_block", str(net), {"target": target, "reason": reason, "result": res})
    return res


def unblock(target: str, cidr: str) -> Dict[str, Any]:
    net = ip_or_net(cidr)
    fn = {"fortigate": _fgt_unblock, "cloudflare": _cf_unblock}.get(target)
    if fn is None:
        raise ToolError(f"Unknown edge target {target} (fortigate, cloudflare)")
    res = fn(net)
    audit("mcp.edge_unblock", str(net), {"target": target, "result": res})
    return res


@tool("Block at FortiGate or Cloudflare", read_only=False, destructive=True, idempotent=True, open_world=True,
      target="fortigate or cloudflare", cidr="IP or CIDR", reason="Comment stored on the rule")
def edge_block(target: Literal["fortigate", "cloudflare"], cidr: str, reason: str = "blocked via Sallyport MCP") -> Dict[str, Any]:
    """Block an address before it reaches Sallyport: FortiGate (address object added to the blocklist address
    group, which must be used by a deny policy) or Cloudflare (IP access rule, account or zone scope).
    Use for persistent attackers; Sallyport bans remain the primary control."""
    from .defense import check_ban_target
    return block(target, check_ban_target(cidr, False), reason)


@tool("Unblock at FortiGate or Cloudflare", read_only=False, destructive=True, idempotent=True, open_world=True,
      target="fortigate or cloudflare", cidr="IP or CIDR")
def edge_unblock(target: Literal["fortigate", "cloudflare"], cidr: str) -> Dict[str, Any]:
    """Remove an address from the FortiGate blocklist group or delete matching Cloudflare IP access rules."""
    return unblock(target, cidr)


@tool("List edge blocks", open_world=True, target="fortigate or cloudflare")
def edge_list(target: Literal["fortigate", "cloudflare"]) -> Dict[str, Any]:
    """Current members of the FortiGate blocklist groups, or Cloudflare block rules."""
    if target == "fortigate":
        s, base = _fgt()
        out = {}
        for ep, grp in (("addrgrp", config.get("FORTIGATE_ADDRGRP")), ("addrgrp6", config.get("FORTIGATE_ADDRGRP") + "-V6")):
            r = s.get(f"{base}/{ep}/{grp}", timeout=TIMEOUT)
            out[grp] = [m["name"] for m in r.json()["results"][0].get("member", [])] if r.ok else f"HTTP {r.status_code}"
        return out
    h, url = _cf()
    r = requests.get(url, headers=h, timeout=TIMEOUT, params={"mode": "block", "per_page": 1000})
    return {"rules": [{"id": x["id"], "value": x["configuration"]["value"], "notes": x.get("notes"),
                       "created_on": x.get("created_on")} for x in r.json().get("result") or []]}


_FGT_LOGS = {
    "traffic-forward": "traffic/forward", "traffic-local": "traffic/local", "traffic-sniffer": "traffic/sniffer",
    "ips": "ips", "anomaly": "anomaly", "webfilter": "webfilter", "app-ctrl": "app-ctrl", "virus": "virus",
    "waf": "waf", "dns": "dns", "ssl": "ssl", "event-system": "event/system", "event-vpn": "event/vpn",
    "event-user": "event/user", "event-router": "event/router", "event-security-rating": "event/security-rating",
}
_FGT_KEEP = ("date", "time", "eventtime", "type", "subtype", "level", "action", "policyid", "policyname", "srcip",
             "srcport", "srcintf", "srccountry", "dstip", "dstport", "dstintf", "dstcountry", "proto", "service",
             "app", "appcat", "attack", "attackid", "severity", "ref", "url", "hostname", "msg", "logdesc", "user",
             "sentbyte", "rcvdbyte", "duration", "crscore", "craction", "threat", "virus", "dtype", "status")


@tool("FortiGate logs", open_world=True, log_type="Which log", source="Where FortiOS stores logs (default FORTIGATE_LOG_SOURCE)",
      ip="Match source OR destination IP", srcip="Source IP", dstip="Destination IP", dstport="Destination port",
      action="e.g. deny, accept, blocked, dropped, detected", policyid="Firewall policy id",
      raw_filter="Extra FortiOS filter, e.g. attack=@SQL or srccountry==China", rows="Max rows (newest first)",
      full="Return every field instead of the common ones")
def fortigate_logs(log_type: Literal["traffic-forward", "traffic-local", "traffic-sniffer", "ips", "anomaly",
                                     "webfilter", "app-ctrl", "virus", "waf", "dns", "ssl", "event-system",
                                     "event-vpn", "event-user", "event-router", "event-security-rating"] = "traffic-forward",
                   source: Optional[Literal["disk", "memory", "fortianalyzer", "forticloud"]] = None,
                   ip: Optional[str] = None, srcip: Optional[str] = None, dstip: Optional[str] = None,
                   dstport: Optional[int] = None, action: Optional[str] = None, policyid: Optional[int] = None,
                   raw_filter: Optional[str] = None, rows: int = 100, full: bool = False) -> Dict[str, Any]:
    """FortiGate log search (traffic, IPS, web filter, app control, events) to correlate edge drops with Sallyport."""
    s, base = _fgt()
    source = source or config.get("FORTIGATE_LOG_SOURCE") or "memory"
    url = base.replace("/cmdb/firewall", f"/log/{source}/{_FGT_LOGS[log_type]}")
    filters: List[str] = []
    if ip:
        a = str(parse_ip(ip))
        filters.append(f"srcip=={a},dstip=={a}")
    for key, val in (("srcip", srcip), ("dstip", dstip)):
        if val:
            filters.append(f"{key}=={parse_ip(val)}")
    for key, val in (("dstport", dstport), ("action", action), ("policyid", policyid)):
        if val not in (None, ""):
            filters.append(f"{key}=={val}")
    if raw_filter:
        filters.append(raw_filter)
    n = max(1, min(int(rows), config.max_rows()))
    params: Dict[str, Any] = {"rows": n, "start": 0}
    if filters:
        params["filter"] = filters
    r = s.get(url, params=params, timeout=60)
    if r.status_code in (401, 403):
        raise ToolError(f"FortiGate refused log read ({r.status_code}): the API profile needs Log & Report: Read")
    if not r.ok:
        raise ToolError(f"FortiGate log query failed: {r.status_code} {r.text[:300]}")
    try:
        data = r.json()
    except ValueError:
        raise ToolError(f"FortiGate returned non-JSON: {r.text[:300]}")
    res = data.get("results") or []
    if not full:
        res = [{k: e[k] for k in _FGT_KEEP if k in e} for e in res]
    return {"source": source, "log_type": log_type, "filters": filters, "rows": len(res),
            "total_lines": data.get("total_lines"), "results": res}


@tool("FortiGate policies", open_world=True, name_contains="Only policies whose name contains this",
      only_inbound="Only policies whose source interface looks like WAN")
def fortigate_policies(name_contains: Optional[str] = None, only_inbound: bool = False) -> Dict[str, Any]:
    """Firewall policies in order, and whether the Sallyport blocklist group is used by an enabled deny policy."""
    s, base = _fgt()
    r = s.get(f"{base}/policy", timeout=TIMEOUT)
    if r.status_code in (401, 403):
        raise ToolError(f"FortiGate refused policy read ({r.status_code}): the API profile needs Firewall: Read")
    r.raise_for_status()
    grp = config.get("FORTIGATE_ADDRGRP")
    names = lambda lst: [m.get("name") for m in lst or []]
    out, blocklist_used = [], False
    for p in r.json().get("results") or []:
        src_if = names(p.get("srcintf"))
        if name_contains and name_contains.lower() not in (p.get("name") or "").lower():
            continue
        if only_inbound and not any("wan" in (i or "").lower() for i in src_if):
            continue
        src = names(p.get("srcaddr")) + names(p.get("srcaddr6"))
        if p.get("action") == "deny" and p.get("status") == "enable" and any(x in (grp, grp + "-V6") for x in src):
            blocklist_used = True
        out.append({"id": p.get("policyid"), "name": p.get("name"), "status": p.get("status"),
                    "action": p.get("action"), "srcintf": src_if, "dstintf": names(p.get("dstintf")),
                    "srcaddr": src, "dstaddr": names(p.get("dstaddr")) + names(p.get("dstaddr6")),
                    "service": names(p.get("service")), "nat": p.get("nat"), "logtraffic": p.get("logtraffic"),
                    "ips_sensor": p.get("ips-sensor"), "av_profile": p.get("av-profile"),
                    "webfilter": p.get("webfilter-profile"), "ssl_ssh_profile": p.get("ssl-ssh-profile")})
    return {"blocklist_group": grp, "blocklist_in_enabled_deny_policy": blocklist_used, "policies": out}


_CF_API = "https://api.cloudflare.com/client/v4"
_CF_EVENT_FIELDS = ("datetime action source ruleId description clientIP clientCountryName clientAsn clientASNDescription "
                    "clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath clientRequestQuery userAgent "
                    "edgeResponseStatus rayName")


def _cf_token() -> Dict[str, str]:
    tok = config.secret("CLOUDFLARE_API_TOKEN")
    if not tok:
        raise ToolError("Cloudflare not configured: set CLOUDFLARE_API_TOKEN in /etc/sallyport/mcp.env")
    return {"Authorization": f"Bearer {tok}"}


def _cf_zones(h: Dict[str, str]) -> List[Dict[str, str]]:
    params: Dict[str, Any] = {"per_page": 50}
    if config.get("CLOUDFLARE_ACCOUNT_ID"):
        params["account.id"] = config.get("CLOUDFLARE_ACCOUNT_ID")
    r = requests.get(f"{_CF_API}/zones", headers=h, params=params, timeout=TIMEOUT)
    data = r.json()
    if not data.get("success"):
        raise ToolError(f"Cloudflare zone list failed (token needs Zone: Read): {data.get('errors')}")
    return [{"id": z["id"], "name": z["name"], "plan": (z.get("plan") or {}).get("name"), "status": z.get("status")}
            for z in data.get("result") or []]


@tool("Cloudflare zones", open_world=True)
def cloudflare_zones() -> Dict[str, Any]:
    """Zones the Cloudflare token can see, with plan and status."""
    return {"zones": _cf_zones(_cf_token())}


@tool("Cloudflare security events", open_world=True, zone="Zone name or id (default: all zones)",
      since="Window start: 1h, 24h or ISO time (free plans keep about 24h)", ip="Client IP",
      action="e.g. block, managed_challenge, js_challenge, challenge, log, skip",
      host="Request host", path_contains="Substring of the request path",
      source="Rule source, e.g. firewallCustom, firewallManaged, waf, ip, country, asn, uablock, bic, hot, l7ddos, ratelimit",
      rows="Max events per zone (newest first)")
def cloudflare_events(zone: Optional[str] = None, since: str = "24h", ip: Optional[str] = None,
                      action: Optional[str] = None, host: Optional[str] = None, path_contains: Optional[str] = None,
                      source: Optional[str] = None, rows: int = 100) -> Dict[str, Any]:
    """Cloudflare firewall/WAF events (what Cloudflare blocked or challenged before it reached the FortiGate)."""
    h = _cf_token()
    zones = _cf_zones(h)
    if zone:
        zones = [z for z in zones if zone in (z["id"], z["name"])]
        if not zones:
            raise ToolError(f"Zone '{zone}' not visible to this token")
    start = since_ts(since).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt: Dict[str, Any] = {"datetime_geq": start}
    if ip:
        flt["clientIP"] = str(parse_ip(ip))
    if action:
        flt["action"] = action
    if host:
        flt["clientRequestHTTPHost"] = host
    if path_contains:
        flt["clientRequestPath_like"] = f"%{path_contains}%"
    if source:
        flt["source"] = source
    n = max(1, min(int(rows), config.max_rows()))
    query = ("query($zone: String!, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: Int!) "
             "{ viewer { zones(filter: {zoneTag: $zone}) { firewallEventsAdaptive(filter: $filter, limit: $limit, "
             "orderBy: [datetime_DESC]) { " + _CF_EVENT_FIELDS + " } } } }")
    out: Dict[str, Any] = {"since": start, "filter": flt, "zones": {}}
    for z in zones:
        r = requests.post(f"{_CF_API}/graphql", headers=h, timeout=60,
                          json={"query": query, "variables": {"zone": z["id"], "filter": flt, "limit": n}})
        try:
            data = r.json()
        except ValueError:
            out["zones"][z["name"]] = {"error": f"HTTP {r.status_code}: {r.text[:200]}"}
            continue
        if data.get("errors"):
            out["zones"][z["name"]] = {"error": [e.get("message") for e in data["errors"]],
                                       "hint": "token needs Zone: Analytics Read; free plans only allow a short window"}
            continue
        zz = ((data.get("data") or {}).get("viewer") or {}).get("zones") or [{}]
        ev = zz[0].get("firewallEventsAdaptive") or []
        out["zones"][z["name"]] = {"events": len(ev), "results": ev}
    return out


@tool("Cloudflare tunnels", open_world=True, include_down="Also list tunnels with no live connector")
def cloudflare_tunnels(include_down: bool = True) -> Dict[str, Any]:
    """Cloudflare tunnels with connector state and every public hostname's backend, flagging hostnames that skip
    Sallyport and DNS records that point at tunnels that no longer exist."""
    h = _cf_token()
    acct = config.get("CLOUDFLARE_ACCOUNT_ID")
    if not acct:
        raise ToolError("Set CLOUDFLARE_ACCOUNT_ID in /etc/sallyport/mcp.env")
    r = requests.get(f"{_CF_API}/accounts/{acct}/cfd_tunnel", headers=h, timeout=TIMEOUT,
                     params={"is_deleted": "false", "per_page": 100}).json()
    if not r.get("success"):
        raise ToolError(f"Tunnel list failed: {r.get('errors')}")
    tunnels = r.get("result") or []
    if not tunnels:
        raise ToolError("No tunnels visible: the token needs Account > Cloudflare One Connector: cloudflared (or Cloudflare Tunnel) Read")
    with db.scope() as s:
        me = {config.get("SALLYPORT_SERVER_IP") or settings_mod.get(s, "general.server_ip") or "0.0.0.0"}
    out, live_ids = [], set()
    for t in tunnels:
        live_ids.add(t["id"])
        conns = t.get("connections") or []
        if not include_down and not conns:
            continue
        c = requests.get(f"{_CF_API}/accounts/{acct}/cfd_tunnel/{t['id']}/configurations", headers=h,
                         timeout=TIMEOUT).json()
        ingress = []
        for i in (((c.get("result") or {}).get("config") or {}).get("ingress") or []):
            svc = i.get("service") or ""
            o = i.get("originRequest") or {}
            ingress.append({"hostname": i.get("hostname"), "path": i.get("path"), "service": svc,
                            "via_sallyport": any(ip in svc for ip in me),
                            "host_header": o.get("httpHostHeader") or None, "no_tls_verify": o.get("noTLSVerify"),
                            "access_jwt": bool(o.get("access"))})
        out.append({"id": t["id"], "name": t.get("name"), "status": t.get("status"),
                    "remote_config": t.get("remote_config"),
                    "connector_ips": sorted({x.get("origin_ip") for x in conns if x.get("origin_ip")}),
                    "versions": sorted({x.get("client_version") for x in conns if x.get("client_version")}),
                    "ingress": ingress})
    stale = []
    for z in _cf_zones(h):
        d = requests.get(f"{_CF_API}/zones/{z['id']}/dns_records", headers=h, timeout=TIMEOUT,
                         params={"type": "CNAME", "per_page": 500}).json()
        for rec in d.get("result") or []:
            tgt = rec.get("content") or ""
            if tgt.endswith(".cfargotunnel.com"):
                tid = tgt.split(".")[0]
                hosts = {i["hostname"] for t in out if t["id"] == tid for i in t["ingress"]}
                if tid not in live_ids:
                    stale.append({"record": rec["name"], "issue": "tunnel deleted"})
                elif hosts and rec["name"] not in hosts:
                    stale.append({"record": rec["name"], "issue": "no ingress rule for this hostname"})
    return {"tunnels": out, "stale_dns": stale}


def _rdns(ip: str) -> Optional[str]:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(3)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None
    finally:
        socket.setdefaulttimeout(old)


def abuseipdb(ip: str) -> Dict[str, Any]:
    key = config.secret("ABUSEIPDB_API_KEY")
    if not key:
        return {"error": "ABUSEIPDB_API_KEY not set in /etc/sallyport/mcp.env"}
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=TIMEOUT,
                         headers={"Key": key, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": config.num("SALLYPORT_MCP_ABUSEIPDB_MAX_AGE_DAYS")})
        r.raise_for_status()
        d = r.json().get("data", {})
    except (requests.RequestException, ValueError) as exc:
        return {"error": str(exc)[:200]}
    return {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt",
                                  "usageType", "isp", "domain", "isTor", "isWhitelisted", "countryCode")}


@tool("IP reputation", open_world=True, ip="IP address", external="Also query AbuseIPDB")
def ip_reputation(ip: str, external: bool = True) -> Dict[str, Any]:
    """Local DB-IP geo/ASN, live reverse DNS, Sallyport's cached bot verification, and (optionally) the
    AbuseIPDB confidence score and report count."""
    ip = parse_ip(ip)
    a = ipaddress.ip_address(ip)
    out: Dict[str, Any] = {"ip": ip, "private": a.is_private, "rdns": _rdns(ip)}
    try:
        out["geo"] = geo.GeoLookup().lookup(ip)
    except Exception as exc:
        out["geo"] = {"error": str(exc)[:200]}
    out["sallyport_intel"] = one("SELECT rdns, verified_bot, fake_bot, first_seen, last_seen FROM ip_intel "
                                 "WHERE ip = CAST(:ip AS inet)", {"ip": ip})
    if external and not a.is_private:
        out["abuseipdb"] = abuseipdb(ip)
    return out


@tool("Report to AbuseIPDB", read_only=False, open_world=True, ip="Attacker IP",
      categories="AbuseIPDB category ids, e.g. 21 (web app attack), 19 (bad web bot), 15 (hacking), 18 (brute force)",
      comment="Evidence such as request paths and times. Never include internal hostnames or IPs")
def report_abuseipdb(ip: str, categories: List[int], comment: str) -> Dict[str, Any]:
    """Submit an abuse report. Public: keep the comment to attack evidence (method, path, rule, UTC time) and
    leave out your domains, internal names and addresses."""
    key = config.secret("ABUSEIPDB_API_KEY")
    if not key:
        raise ToolError("ABUSEIPDB_API_KEY not set in /etc/sallyport/mcp.env")
    ip = parse_ip(ip)
    if ipaddress.ip_address(ip).is_private:
        raise ToolError("Refusing to report a private address")
    r = requests.post("https://api.abuseipdb.com/api/v2/report", timeout=TIMEOUT,
                      headers={"Key": key, "Accept": "application/json"},
                      data={"ip": ip, "categories": ",".join(str(int(c)) for c in categories), "comment": comment[:1024]})
    audit("mcp.abuseipdb_report", ip, {"categories": categories, "status": r.status_code})
    try:
        return {"status": r.status_code, "response": r.json()}
    except ValueError:
        return {"status": r.status_code, "response": r.text[:500]}


def configured() -> Dict[str, bool]:
    return {"fortigate": bool(config.get("FORTIGATE_URL") and config.secret("FORTIGATE_API_TOKEN")),
            "cloudflare": bool(config.secret("CLOUDFLARE_API_TOKEN")),
            "abuseipdb": bool(config.secret("ABUSEIPDB_API_KEY")), "nvd_key": bool(config.secret("NVD_API_KEY"))}

