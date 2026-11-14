"""Private-repo checkout: the clone carries the adapter's token for the allowlisted repo only (never for another repo)."""
import base64
from types import SimpleNamespace

from remediation.scm.github import GitHubAdapter
from remediation.scm.guard import GitHubGuard
from remediation.service import Service


def _adapter():
    return GitHubAdapter(lambda: "tok-123", GitHubGuard("acme/widgets", dry_run=True))


def test_clone_token_only_for_the_allowed_repo():
    a = _adapter()
    assert a.clone_token_provider("acme/widgets")() == "tok-123"
    assert a.clone_token_provider("ACME/Widgets")() == "tok-123"     # allowlist match is case-insensitive
    assert a.clone_token_provider("evil/other") is None


def _checkout(monkeypatch, tmp_path, repo, scm):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return SimpleNamespace(returncode=0, stderr="")
    monkeypatch.setattr("remediation.service.subprocess.run", fake_run)
    scm.clone_url = lambda r: f"https://github.com/{r}.git"
    dest = tmp_path / "r"; dest.mkdir()
    Service.checkout(SimpleNamespace(scm=scm, forbid_local_path=False), {"repo": repo}, dest)
    return seen["argv"]


def test_checkout_sends_the_header_for_the_allowed_repo(monkeypatch, tmp_path):
    argv = _checkout(monkeypatch, tmp_path, "acme/widgets", _adapter())
    hdr = next(a for a in argv if a.startswith("http.extraheader="))
    assert base64.b64decode(hdr.split("Basic ")[1]).decode() == "x-access-token:tok-123"


def test_checkout_is_anonymous_for_any_other_repo(monkeypatch, tmp_path):
    argv = _checkout(monkeypatch, tmp_path, "evil/other", _adapter())
    assert not any("extraheader" in a for a in argv)


def test_checkout_without_a_github_adapter_is_unchanged(monkeypatch, tmp_path):
    argv = _checkout(monkeypatch, tmp_path, "acme/widgets", SimpleNamespace())
    assert not any("extraheader" in a for a in argv)


def test_implicit_token_that_cannot_be_read_falls_back_to_anonymous(monkeypatch, tmp_path):
    """The fix-job build role cannot read github_token: its clone must go anonymous, not crash."""
    def boom(): raise PermissionError("AccessDenied")
    a = GitHubAdapter(boom, GitHubGuard("acme/widgets", dry_run=True))
    argv = _checkout(monkeypatch, tmp_path, "acme/widgets", a)
    assert not any("extraheader" in x for x in argv)
