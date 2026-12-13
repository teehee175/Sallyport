"""Exploit feed watcher: turns new nuclei CVE templates and CISA KEV entries into exploit-shield patterns."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

import requests
import yaml
from sqlalchemy import text

from . import db, exploits
from . import notify
from . import settings as settings_mod
from . import validate as v
from .agent import client as agent
from .db.models import AuditLog, utcnow

log = logging.getLogger("sallyport.feeds")

STATE_FILE = os.environ.get("SALLYPORT_FEEDS_STATE", "/var/lib/sallyport/feeds/state.json")
NUCLEI_REPO = "projectdiscovery/nuclei-templates"
NUCLEI_BRANCH = "main"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GH_API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
TIMEOUT = 30
UA = "sallyport-feeds"
TEMPLATE_DIRS = ("http/cves/", "http/vulnerabilities/")
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
REPLAY_DAYS = 30
REPLAY_CAP = 1_000_000
# Endpoints too generic to block on their own; a pattern on them needs a distinctive query parameter.
GENERIC = {
    "/", "/index.php", "/index.html", "/wp-login.php", "/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php",
    "/xmlrpc.php", "/wp-json", "/wp-json/", "/api", "/api/", "/login", "/admin", "/admin/", "/graphql",
    "/wp-admin/", "/wp-admin/index.php", "/wp-cron.php", "/robots.txt", "/favicon.ico",
}
DISTINCT_PARAMS = ("action", "page", "rest_route", "do", "task", "option", "view", "controller", "module", "cmd")
_VAR = re.compile(r"\{\{[^}]*\}\}")


def _now() -> dt.datetime:
    return utcnow()


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = UA
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        s.headers["Authorization"] = f"Bearer {tok}"
    return s


def load_state() -> Dict[str, Any]:
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE_FILE)


# ---- sources -------------------------------------------------------------------------------------------------

def nuclei_head(http: requests.Session) -> str:
    r = http.get(f"{GH_API}/repos/{NUCLEI_REPO}/commits/{NUCLEI_BRANCH}", timeout=TIMEOUT,
                 headers={"Accept": "application/vnd.github.sha"})
    r.raise_for_status()
    return r.text.strip()


def nuclei_sha_days_ago(http: requests.Session, days: int) -> Optional[str]:
    until = (_now() - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = http.get(f"{GH_API}/repos/{NUCLEI_REPO}/commits", timeout=TIMEOUT,
                 params={"sha": NUCLEI_BRANCH, "until": until, "per_page": 1})
    r.raise_for_status()
    data = r.json()
    return data[0]["sha"] if data else None


def nuclei_new_files(http: requests.Session, base: str, head: str) -> List[str]:
    out: List[str] = []
    for page in range(1, 11):
        r = http.get(f"{GH_API}/repos/{NUCLEI_REPO}/compare/{base}...{head}", timeout=TIMEOUT,
                     params={"per_page": 100, "page": page})
        r.raise_for_status()
        files = r.json().get("files") or []
        for f in files:
            name = f.get("filename") or ""
            if f.get("status") in ("added", "renamed") and name.endswith(".yaml") and name.startswith(TEMPLATE_DIRS):
                out.append(name)
        if len(files) < 100:
            break
    return sorted(set(out))


def fetch_template(http: requests.Session, ref: str, path: str) -> Optional[Dict[str, Any]]:
    r = http.get(f"{RAW}/{NUCLEI_REPO}/{ref}/{path}", timeout=TIMEOUT)
    if r.status_code != 200:
        return None
    try:
        doc = yaml.safe_load(r.text)
    except yaml.YAMLError:
        return None
    return doc if isinstance(doc, dict) else None


def kev_catalog(http: requests.Session) -> List[Dict[str, Any]]:
    r = http.get(KEV_URL, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json().get("vulnerabilities") or []


# ---- template -> pattern -------------------------------------------------------------------------------------

def _request_targets(doc: Dict[str, Any]) -> List[str]:
    """Request URIs (path + query) a template sends, with nuclei variables still in place."""
    out: List[str] = []
    for block in (doc.get("http") or doc.get("requests") or []):
        if not isinstance(block, dict):
            continue
        for p in block.get("path") or []:
            p = str(p)
            m = re.match(r"\{\{(?:BaseURL|RootURL|Hostname)\}\}(.*)", p)
            if m:
                out.append(m.group(1) or "/")
        for raw in block.get("raw") or []:
            first = str(raw).lstrip().split("\n", 1)[0].strip()
            parts = first.split()
            if len(parts) >= 2 and parts[1].startswith("/"):
                out.append(parts[1])
    return out


def _literal_len(s: str) -> int:
    return len(_VAR.sub("", s))


def _escape(s: str) -> str:
    return "".join(r"[^/?&]*" if i % 2 else re.escape(chunk)
                   for i, chunk in enumerate(re.split(r"(\{\{[^}]*\}\})", s)))


def pattern_for(target: str) -> Optional[str]:
    """A conservative raw-URI regex for one template request, or None when the request is too generic."""
    target = target.strip()
    if not target.startswith("/") or "\n" in target:
        return None
    path, _, query = target.partition("?")
    path = re.sub(r"/{2,}", "/", path)
    norm = unquote(_VAR.sub("", path)).rstrip("/") or "/"
    if norm in GENERIC or norm + "/" in GENERIC or _VAR.fullmatch(path.strip("/") or "x"):
        params = []
        for kv in query.split("&"):
            k, _, val = kv.partition("=")
            if k.lower() in DISTINCT_PARAMS and val and _literal_len(val) >= 4 and not _VAR.fullmatch(val):
                params.append((k, val))
        if not params:
            return None
        k, val = params[0]
        rx = _escape(path) + r"\?(?:[^#]*&)?" + re.escape(k) + "=" + _escape(val)
    else:
        if _literal_len(path) < 12 or path.count("/") < 2 and "." not in path:
            return None
        rx = _escape(path) + r"(?:$|[?/;#])"
    if len(rx) > exploits.MAX_EXTRA_LEN:
        return None
    return rx


def candidates_from_template(doc: Dict[str, Any], path: str) -> Dict[str, Any]:
    info = doc.get("info") or {}
    cls = info.get("classification") or {}
    cve = cls.get("cve-id")
    if isinstance(cve, list):
        cve = cve[0] if cve else None
    tags = info.get("tags") or ""
    tags = [t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags) if str(t).strip()]
    pats: List[Tuple[str, str]] = []
    for t in _request_targets(doc):
        rx = pattern_for(t)
        if rx and rx not in [p for p, _ in pats]:
            pats.append((rx, t))
    return {"template": path, "id": doc.get("id") or os.path.basename(path)[:-5], "name": info.get("name") or "",
            "severity": str(info.get("severity") or "info").lower(), "cve": (str(cve).upper() if cve else None),
            "tags": tags, "patterns": pats[:3]}


# ---- safety ---------------------------------------------------------------------------------------------------

def _replay_rows() -> List[Tuple[str, int, Optional[str]]]:
    since = _now() - dt.timedelta(days=REPLAY_DAYS)
    with db.scope("log") as s:
        res = s.execute(text(f"SELECT path, query, status, blocked FROM http_requests WHERE ts >= :since "
                             f"ORDER BY id DESC LIMIT {REPLAY_CAP}"), {"since": since})
        return [((r.path or "") + ("?" + r.query if r.query else ""), int(r.status or 0), r.blocked) for r in res]


def replay(rx: str, rows: Iterable[Tuple[str, int, Optional[str]]]) -> Tuple[int, int]:
    """(matches, matches that were answered 2xx/3xx and not blocked)."""
    c = re.compile(rx, re.I)
    hits = legit = 0
    for uri, status, blocked in rows:
        if c.search(uri):
            hits += 1
            if blocked is None and 200 <= status < 400:
                legit += 1
    return hits, legit


def _already_covered(target: str) -> bool:
    sample = _VAR.sub("x", target)
    return bool(exploits.match(path=unquote(sample.split("?", 1)[0]), raw=sample))


# ---- main -----------------------------------------------------------------------------------------------------

def _slug(c: Dict[str, Any]) -> str:
    base = c["cve"] or c["id"]
    return ("feed-" + re.sub(r"[^A-Za-z0-9-]+", "-", base)).strip("-")[:40]


def _audit(s: Any, action: str, target: str, detail: Dict[str, Any]) -> None:
    s.add(AuditLog(username="feeds", ip="local", action=action[:64], target=target[:128], detail=detail))


def _notify(url: str, lines: List[str]) -> None:
    err = notify.send(url, "Sallyport exploit feed", lines)
    if err:
        log.warning("notify failed: %s", err)


def expire(st: Dict[str, Any], entries: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Drop expired entries that never caught anything; keep ones that did."""
    now = _now()
    keep, dropped = [], []
    due = [e for e in entries if not e.get("keep") and e.get("expires")
           and dt.datetime.fromisoformat(e["expires"]) <= now]
    hits: Dict[str, int] = {}
    if due:
        with db.scope("log") as s:
            for r in s.execute(text("SELECT rule, count(*) AS n FROM http_requests WHERE rule = ANY(:ids) GROUP BY rule"),
                               {"ids": [e["id"] for e in due]}):
                hits[r.rule] = int(r.n)
    for e in entries:
        if e in due:
            if hits.get(e["id"]):
                e["keep"], e["kept_reason"] = True, f"caught {hits[e['id']]} attack requests"
            else:
                dropped.append(e["id"])
                continue
        keep.append(e)
    return keep, dropped


def run(dry_run: bool = False, backfill_days: int = 0) -> Dict[str, Any]:
    with db.scope() as s:
        st = settings_mod.get_all(s)
    if not st.get("feeds.enabled", True) and not dry_run:
        return {"skipped": "feeds.enabled is off"}
    http = _session()
    state = load_state()
    report: Dict[str, Any] = {"added": [], "rejected": [], "notices": [], "expired": []}
    min_sev = SEVERITY.get(str(st.get("feeds.min_severity") or "medium").lower(), 2)
    match_tags = {t.lower() for t in st.get("feeds.match_tags") or []}
    entries: List[Dict[str, Any]] = list(st.get("security.exploit_feed") or [])
    entries, report["expired"] = expire(st, entries)
    known = {e["rx"] for e in entries} | set(st.get("security.exploit_extra") or [])

    # nuclei-templates: templates added since the last run
    head = nuclei_head(http)
    base = state.get("nuclei_sha")
    if backfill_days:
        base = nuclei_sha_days_ago(http, backfill_days) or base
    templates: List[Tuple[Dict[str, Any], bool]] = []
    if base and base != head:
        for path in nuclei_new_files(http, base, head):
            doc = fetch_template(http, head, path)
            if doc:
                templates.append((candidates_from_template(doc, path), False))

    # CISA KEV: newly listed CVEs; look up a nuclei template for each
    kev_seen = set(state.get("kev_seen") or [])
    catalog = kev_catalog(http)
    new_kev = [k for k in catalog if k.get("cveID") not in kev_seen]
    if backfill_days:
        cutoff = (_now() - dt.timedelta(days=backfill_days)).date().isoformat()
        new_kev = [k for k in catalog if (k.get("dateAdded") or "") >= cutoff]
    if kev_seen or backfill_days:
        have = {c["cve"] for c, _ in templates}
        for k in new_kev:
            cve = k.get("cveID") or ""
            m = re.match(r"CVE-(\d{4})-\d+$", cve)
            if not m:
                continue
            if cve in have:
                for c, _ in templates:
                    if c["cve"] == cve:
                        c["kev"] = True
                continue
            doc = fetch_template(http, head, f"http/cves/{m.group(1)}/{cve}.yaml")
            if doc:
                c = candidates_from_template(doc, f"http/cves/{m.group(1)}/{cve}.yaml")
                c["kev"] = True
                templates.append((c, True))
            else:
                report["notices"].append(f"KEV {cve} {k.get('vendorProject')} {k.get('product')}: no nuclei template yet")
    state["kev_seen"] = sorted({k.get("cveID") for k in catalog if k.get("cveID")})
    state["nuclei_sha"] = head

    # filter to what matters, then replay against our own traffic
    picked = []
    for c, _ in templates:
        relevant = c.get("kev") or "kev" in c["tags"] or bool(match_tags & set(c["tags"]))
        if not relevant or (SEVERITY.get(c["severity"], 0) < min_sev and not c.get("kev")):
            continue
        if not c["patterns"]:
            report["rejected"].append({"template": c["template"], "why": "no specific request path (body-only exploit)"})
            continue
        picked.append(c)
    rows = _replay_rows() if picked else []
    max_total = int(st.get("feeds.max_patterns") or 300)
    max_run = int(st.get("feeds.max_per_run") or 15)
    expire_days = int(st.get("feeds.expire_days") or 0)
    added = 0
    for c in picked:
        for rx, target in c["patterns"]:
            if rx in known:
                continue
            if _already_covered(target):
                report["rejected"].append({"template": c["template"], "rx": rx, "why": "built-in rule already covers it"})
                continue
            if added >= max_run or len(entries) >= max_total:
                report["rejected"].append({"template": c["template"], "rx": rx, "why": "cap reached"})
                continue
            try:
                exploits.clean_extra([rx])
            except v.ValidationError as exc:
                report["rejected"].append({"template": c["template"], "rx": rx, "why": str(exc)})
                continue
            hits, legit = replay(rx, rows)
            if legit:
                report["rejected"].append({"template": c["template"], "rx": rx,
                                           "why": f"matched {legit} answered requests in {REPLAY_DAYS}d"})
                continue
            eid = _slug(c)
            n = sum(1 for e in entries if e["id"] == eid or e["id"].startswith(eid + "-"))
            if n:
                eid = f"{eid}-{n + 1}"
            now = _now()
            e = {"id": eid, "rx": rx, "cve": c["cve"], "name": c["name"][:120], "severity": c["severity"],
                 "template": c["template"], "kev": bool(c.get("kev")), "seen_30d": hits,
                 "added": now.isoformat(), "keep": False,
                 "expires": (now + dt.timedelta(days=expire_days)).isoformat() if expire_days else None}
            entries.append(e)
            known.add(rx)
            report["added"].append(e)
            added += 1

    if dry_run:
        report["state_would_be"] = {"nuclei_sha": head, "kev_seen": len(state["kev_seen"])}
        report["templates_checked"] = len(templates)
        return report
    changed = bool(report["added"] or report["expired"]) and bool(st.get("feeds.auto_add", True))
    with db.scope() as s:
        if changed:
            settings_mod.put(s, "security.exploit_feed", entries)
            settings_mod.bump_generation(s)
        for e in report["added"]:
            _audit(s, "feeds.add" if changed else "feeds.candidate", e["id"],
                   {k: e[k] for k in ("rx", "cve", "name", "severity", "template", "kev", "seen_30d")})
        for eid in report["expired"]:
            _audit(s, "feeds.expire", eid, {})
        for n in report["notices"]:
            _audit(s, "feeds.notice", n.split(" ", 2)[1] if n.startswith("KEV ") else "", {"text": n})
    if changed:
        res = agent.call("apply", {"summary": f"exploit feed: +{len(report['added'])} -{len(report['expired'])}"},
                         user="feeds", timeout=600)
        report["apply"] = {"ok": bool(res.get("ok")) if isinstance(res, dict) else res}
    save_state(state)
    verb = "+" if changed else "candidate"
    _notify(str(st.get("feeds.notify_url") or ""),
            [f"{verb} {e['cve'] or e['id']} ({e['severity']}) {e['name']}: {e['rx']}" for e in report["added"]]
            + [f"- {eid} expired" for eid in report["expired"]]
            + (report["notices"][:10] if st.get("feeds.notify_notices", True) else []))
    report["templates_checked"] = len(templates)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="sallyport-feeds", description=__doc__)
    ap.add_argument("--dry-run", action="store_true", help="show what would be added; change nothing")
    ap.add_argument("--backfill-days", type=int, default=0, help="also consider templates/KEV entries from the last N days")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        from .cli import _load_env
        _load_env()
    except Exception:
        pass
    try:
        rep = run(dry_run=args.dry_run, backfill_days=args.backfill_days)
    except requests.RequestException as exc:
        log.error("feed fetch failed: %s", exc)
        return 2
    print(json.dumps(rep, default=str, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
