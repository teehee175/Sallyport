import datetime as dt
import shutil
import subprocess
from pathlib import Path

import pytest

from sallyport import update
from sallyport.agent import server

needs_tools = pytest.mark.skipif(not (shutil.which("git") and shutil.which("ssh-keygen")),
                                 reason="needs git and ssh-keygen")


def test_newest_picks_the_highest_release_above_current():
    tags = ["v0.1.0", "v0.2.0", "v0.10.1", "v0.9.9", "v1.0.0-rc1", "latest", "v0.10.0"]
    assert update.newest(tags, current="0.1.0") == "v0.10.1"
    assert update.newest(tags, current="0.10.1") is None
    assert update.newest(["v0.0.9"], current="0.1.0") is None


@pytest.mark.parametrize("window,hour,minute,inside", [
    ("03:00-05:00", 3, 0, True), ("03:00-05:00", 4, 59, True), ("03:00-05:00", 5, 0, False),
    ("23:00-01:30", 23, 30, True), ("23:00-01:30", 1, 0, True), ("23:00-01:30", 2, 0, False),
    ("03:00-03:00", 3, 0, False), ("bad", 3, 0, False), ("25:00-26:00", 1, 0, False),
])
def test_in_window(window, hour, minute, inside):
    assert update.in_window(window, dt.datetime(2026, 1, 1, hour, minute)) is inside


@pytest.mark.parametrize("repo,ok", [
    ("https://github.com/example/sallyport.git", True), ("file:///srv/git/sallyport.git", True),
    ("/srv/git/sallyport.git", True), ("ext::sh -c touch% /tmp/pwned", False), ("git@github.com:x/y.git", False),
    ("http://example.com/repo.git", False),
])
def test_only_safe_sources_are_accepted(repo, ok, tmp_path, monkeypatch):
    signers = tmp_path / "allowed_signers"
    signers.write_text('release namespaces="git" ssh-ed25519 AAAA\n')
    monkeypatch.setattr(update.paths, "UPDATE_SIGNERS", signers)
    assert (update.not_ready(update.Config(repo=repo)) is None) is ok


def test_updates_need_a_trusted_key(tmp_path, monkeypatch):
    signers = tmp_path / "allowed_signers"
    signers.write_text("# no keys yet\n\n")
    monkeypatch.setattr(update.paths, "UPDATE_SIGNERS", signers)
    assert "trusted release key" in update.not_ready(update.Config(repo="https://example.com/r.git"))


def test_agent_exposes_update_commands_to_the_panel_only():
    for name in ("update.status", "update.check", "update.apply"):
        assert server.REGISTRY[name][1] == {"web", "root"}


def run(*args, cwd=None, env=None):
    subprocess.run(list(args), cwd=cwd, env=env, check=True, capture_output=True)


@pytest.fixture
def signed_repo(tmp_path):
    """A repository with signed tags v0.2.0 and v0.3.0 and an allowed_signers file for the key."""
    key = tmp_path / "release_key"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test release", "-f", str(key))
    signers = tmp_path / "allowed_signers"
    signers.write_text(f'release namespaces="git" {(tmp_path / "release_key.pub").read_text()}')
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "gpg.format=ssh",
           "-c", f"user.signingkey={key}"]
    run("git", "init", "-q", str(repo))
    for ver in ("0.2.0", "0.3.0"):
        (repo / "VERSION").write_text(ver)
        run("git", *cfg, "add", "VERSION", cwd=repo)
        run("git", *cfg, "commit", "-q", "-m", f"release {ver}", cwd=repo)
        run("git", *cfg, "tag", "-s", f"v{ver}", "-m", f"Sallyport v{ver}\n\nNotes for {ver}.", cwd=repo)
    run("git", *cfg, "tag", "-a", "v0.4.0", "-m", "unsigned", cwd=repo)
    return {"repo": repo, "signers": signers, "key": key, "cfg": cfg, "tmp": tmp_path}


@needs_tools
def test_signed_tag_fetched_and_verified(signed_repo):
    mirror = signed_repo["tmp"] / "mirror.git"
    assert update.remote_tags(str(signed_repo["repo"])) == ["v0.2.0", "v0.3.0", "v0.4.0"]
    update.fetch_tag(str(signed_repo["repo"]), "v0.3.0", git_dir=mirror)
    info = update.verify_tag("v0.3.0", git_dir=mirror, signers=signed_repo["signers"])
    assert info["signer"] == "release"
    assert info["notes"].startswith("Sallyport v0.3.0") and "Notes for 0.3.0." in info["notes"]


@needs_tools
def test_unsigned_tag_is_refused(signed_repo):
    mirror = signed_repo["tmp"] / "mirror.git"
    update.fetch_tag(str(signed_repo["repo"]), "v0.4.0", git_dir=mirror)
    with pytest.raises(update.UpdateError, match="not SSH-signed"):
        update.verify_tag("v0.4.0", git_dir=mirror, signers=signed_repo["signers"])


@needs_tools
def test_tag_signed_by_an_unknown_key_is_refused(signed_repo):
    other = signed_repo["tmp"] / "other_key"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other))
    signers = signed_repo["tmp"] / "other_signers"
    signers.write_text(f'release namespaces="git" {(signed_repo["tmp"] / "other_key.pub").read_text()}')
    mirror = signed_repo["tmp"] / "mirror.git"
    update.fetch_tag(str(signed_repo["repo"]), "v0.3.0", git_dir=mirror)
    with pytest.raises(update.UpdateError, match="not in the trusted release keys"):
        update.verify_tag("v0.3.0", git_dir=mirror, signers=signers)


@needs_tools
def test_old_signed_tag_republished_under_a_new_name_is_refused(signed_repo):
    repo = signed_repo["repo"]
    old_tag_object = subprocess.run(["git", "rev-parse", "v0.2.0"], cwd=repo, capture_output=True,
                                    text=True, check=True).stdout.strip()
    run("git", "update-ref", "refs/tags/v9.9.9", old_tag_object, cwd=repo)
    mirror = signed_repo["tmp"] / "mirror.git"
    update.fetch_tag(str(repo), "v9.9.9", git_dir=mirror)
    with pytest.raises(update.UpdateError, match="named 'v0.2.0'"):
        update.verify_tag("v9.9.9", git_dir=mirror, signers=signed_repo["signers"])


@needs_tools
def test_check_reports_the_newest_signed_release(signed_repo, monkeypatch):
    monkeypatch.setattr(update.paths, "UPDATE_SIGNERS", signed_repo["signers"])
    monkeypatch.setattr(update, "MIRROR", signed_repo["tmp"] / "mirror.git")
    run("git", "tag", "-d", "v0.4.0", cwd=signed_repo["repo"])
    res = update.check(update.Config(repo=str(signed_repo["repo"])))
    assert res["error"] is None
    assert res["available"] and res["latest"] == "v0.3.0" and res["signer"] == "release"


@needs_tools
def test_release_workflow_verify_command(signed_repo, capsys):
    git_dir = Path(signed_repo["repo"]) / ".git"
    assert update.main(["verify", "v0.3.0", "--git-dir", str(git_dir), "--signers", str(signed_repo["signers"])]) == 0
    assert '"signer": "release"' in capsys.readouterr().out
    assert update.main(["verify", "v0.4.0", "--git-dir", str(git_dir), "--signers", str(signed_repo["signers"])]) == 1
