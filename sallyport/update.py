"""Signed-release updates: find newer vX.Y.Z tags, check their SSH signatures, start the root runner.

Imports nothing outside the standard library, so the release workflow can run `python3 -m sallyport.update verify`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import __version__, paths

TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
WINDOW_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)-([01]?\d|2[0-3]):([0-5]\d)$")
# git's ext:: and other transports can run commands, so only these sources are accepted.
SOURCE_RE = re.compile(r"^(https://[^\s'\"\\]+|file:///[^\s'\"\\]+|/[^\s'\"\\]+)$")
SIG_BEGIN = b"-----BEGIN SSH SIGNATURE-----"
SIG_END = b"-----END SSH SIGNATURE-----"
MIRROR = paths.UPDATE_DIR / "mirror.git"


class UpdateError(Exception):
    pass


def version_tuple(value: str) -> Optional[Tuple[int, int, int]]:
    m = TAG_RE.match(value if value.startswith("v") else "v" + value)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def newest(tags: Iterable[str], current: str = __version__) -> Optional[str]:
    """The highest vX.Y.Z tag above the running version, or None."""
    cur = version_tuple(current) or (0, 0, 0)
    best: Optional[str] = None
    for tag in tags:
        if not TAG_RE.match(tag):
            continue
        ver = version_tuple(tag)
        if ver and ver > cur and (best is None or ver > version_tuple(best)):
            best = tag
    return best


def in_window(window: str, now: dt.datetime) -> bool:
    """True when `now` falls inside an HH:MM-HH:MM window; windows may wrap past midnight."""
    m = WINDOW_RE.match((window or "").strip())
    if not m:
        return False
    start, end = int(m.group(1)) * 60 + int(m.group(2)), int(m.group(3)) * 60 + int(m.group(4))
    t = now.hour * 60 + now.minute
    if start == end:
        return False
    return start <= t < end if start < end else (t >= start or t < end)


@dataclass
class Config:
    repo: str = ""


def load_config(path: Optional[Path] = None) -> Config:
    from .env import load_env_file

    return Config(repo=load_env_file(path or paths.UPDATE_CONF).get("SALLYPORT_UPDATE_REPO", "").strip())


def trusted_keys(path: Optional[Path] = None) -> int:
    try:
        lines = (path or paths.UPDATE_SIGNERS).read_text().splitlines()
    except OSError:
        return 0
    return sum(1 for line in lines if line.strip() and not line.lstrip().startswith("#"))


def not_ready(cfg: Config) -> Optional[str]:
    """Why updates can't run on this machine, or None."""
    if not cfg.repo:
        return f"no release source: set SALLYPORT_UPDATE_REPO in {paths.UPDATE_CONF}"
    if not SOURCE_RE.match(cfg.repo):
        return f"release source in {paths.UPDATE_CONF} must be an https:// or file:// git URL"
    if not trusted_keys():
        return f"no trusted release key in {paths.UPDATE_SIGNERS}"
    return None


def _git(*args: str, raw: bool = False, timeout: int = 180):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https:file",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
    r = subprocess.run(["git", *args], capture_output=True, env=env, timeout=timeout)
    if r.returncode != 0:
        raise UpdateError(f"git {args[0] if args[0] != '--git-dir' else args[2]}: "
                          f"{r.stderr.decode(errors='replace').strip()[:400]}")
    return r.stdout if raw else r.stdout.decode(errors="replace")


def remote_tags(repo: str) -> List[str]:
    out = _git("ls-remote", "--tags", "--refs", repo, "refs/tags/v*", timeout=60)
    return [line.split("refs/tags/", 1)[1] for line in out.splitlines() if "refs/tags/" in line]


def fetch_tag(repo: str, tag: str, git_dir: Path = MIRROR) -> None:
    if not TAG_RE.match(tag):
        raise UpdateError(f"not a release tag: {tag!r}")
    if not (git_dir / "HEAD").exists():
        git_dir.parent.mkdir(parents=True, exist_ok=True)
        _git("init", "--bare", "-q", str(git_dir))
    _git("--git-dir", str(git_dir), "fetch", "-q", "--no-tags", "--force", "--depth=1", repo,
         f"+refs/tags/{tag}:refs/tags/{tag}")


def _split_signed(raw: bytes) -> Tuple[bytes, bytes]:
    start = raw.find(SIG_BEGIN)
    end = raw.find(SIG_END, start + 1)
    if start < 0 or end < 0:
        raise UpdateError("the tag is not SSH-signed")
    return raw[:start], raw[start:end + len(SIG_END)] + b"\n"


def _headers(payload: bytes) -> Tuple[Dict[str, str], str]:
    head, _, message = payload.decode(errors="replace").partition("\n\n")
    hdr: Dict[str, str] = {}
    for line in head.splitlines():
        key, _, value = line.partition(" ")
        hdr.setdefault(key, value)
    return hdr, message


def verify_signature(payload: bytes, signature: bytes, signers: Path) -> str:
    """Check an SSH signature (namespace "git") against an allowed_signers file; returns the signer."""
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "tag.sig"
        sig.write_bytes(signature)
        r = subprocess.run(["ssh-keygen", "-Y", "find-principals", "-f", str(signers), "-s", str(sig)],
                           capture_output=True, text=True, timeout=30)
        principals = r.stdout.split()
        if r.returncode != 0 or not principals:
            raise UpdateError("signed by a key that is not in the trusted release keys")
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", principals[0], "-n", "git",
                            "-s", str(sig)], input=payload, capture_output=True, timeout=30)
        if r.returncode != 0:
            raise UpdateError("signature check failed: " + r.stderr.decode(errors="replace").strip()[:300])
        return principals[0]


def verify_tag(tag: str, git_dir: Path = MIRROR, signers: Optional[Path] = None) -> dict:
    """Verify a fetched tag object; a ref renamed to point at an older signed tag fails the name check."""
    raw = _git("--git-dir", str(git_dir), "cat-file", "tag", tag, raw=True)
    payload, signature = _split_signed(raw)
    hdr, message = _headers(payload)
    if hdr.get("tag") != tag:
        raise UpdateError(f"the tag object is named {hdr.get('tag')!r}, not {tag!r}")
    if hdr.get("type") != "commit":
        raise UpdateError("the tag does not point at a commit")
    signer = verify_signature(payload, signature, signers or paths.UPDATE_SIGNERS)
    return {"tag": tag, "commit": hdr.get("object", ""), "signer": signer, "notes": message.strip()[:4000]}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def check(cfg: Optional[Config] = None) -> dict:
    """Look for a newer signed release; the result is what the panel shows."""
    cfg = cfg or load_config()
    res = {"at": now_iso(), "current": __version__,
           "latest": None, "available": False, "error": None, "notes": "", "signer": ""}
    reason = not_ready(cfg)
    if reason:
        res["error"] = reason
        return res
    try:
        tag = newest(remote_tags(cfg.repo))
        if tag:
            fetch_tag(cfg.repo, tag)
            info = verify_tag(tag)
            res.update(latest=tag, available=True, notes=info["notes"], signer=info["signer"])
    except (UpdateError, subprocess.SubprocessError, OSError) as exc:
        res["error"] = str(exc)[:500]
    return res


def read_status() -> dict:
    try:
        return json.loads(paths.UPDATE_STATUS.read_text())
    except (OSError, ValueError):
        return {}


def write_status(data: dict) -> None:
    paths.UPDATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = paths.UPDATE_STATUS.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, default=str))
    os.chmod(tmp, 0o600)
    os.replace(tmp, paths.UPDATE_STATUS)


def running() -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", paths.UPDATE_UNIT]).returncode == 0


def summary() -> dict:
    cfg = load_config()
    return {"current": __version__, "repo": cfg.repo, "trusted_keys": trusted_keys(), "not_ready": not_ready(cfg),
            "running": running(), "run": read_status()}


def launch(tag: str, user: str) -> dict:
    """Start the root runner in its own transient unit, so restarting Sallyport's services doesn't stop it."""
    if not TAG_RE.match(tag):
        raise UpdateError(f"not a release tag: {tag!r}")
    reason = not_ready(load_config())
    if reason:
        raise UpdateError(reason)
    if running():
        raise UpdateError("an update is already running")
    user = re.sub(r"[^\w.:@-]", "", user)[:64] or "unknown"
    # Run from the real environment directory: the installer repoints the venv symlink mid-update.
    python = Path(os.path.realpath(paths.VENV_DIR)) / "bin" / "python"
    r = subprocess.run(["systemd-run", f"--unit={paths.UPDATE_UNIT}", "--collect", "--quiet",
                        f"--description=Sallyport update to {tag}", str(python), "-m", "sallyport.updater",
                        "apply", "--tag", tag, "--user", user], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise UpdateError("could not start the update: " + (r.stderr or r.stdout).strip()[:300])
    return {"started": tag}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m sallyport.update", description="Check a signed release tag")
    sub = p.add_subparsers(dest="cmd", required=True)
    vp = sub.add_parser("verify", help="verify a tag in a local repository and print its details as JSON")
    vp.add_argument("tag")
    vp.add_argument("--git-dir", default=".git")
    vp.add_argument("--signers", default="deploy/release/allowed_signers")
    a = p.parse_args(argv)
    try:
        print(json.dumps(verify_tag(a.tag, Path(a.git_dir), Path(a.signers)), indent=2))
    except UpdateError as exc:
        print(f"{a.tag}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
