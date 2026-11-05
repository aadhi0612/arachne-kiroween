"""Guardrails for the broad-scope token. No network, no token: every violation must be raised BEFORE a request is made."""
import json, logging, httpx, pytest
from remediation.scm.github import GitHubAdapter, GitHubError
from remediation.scm.guard import GitHubGuard, GuardViolation

REPO = "aadhi0612/vulnerabilities"; BR = "remediation/abcdef12-pip-direct-simple"


class Net:
    def __init__(self): self.reqs = []
    def __call__(self, req):
        self.reqs.append((req.method, req.url.path))
        p, m = req.url.path, req.method
        if m == "GET" and p.endswith("/pulls"): return httpx.Response(200, json=[])
        if m == "GET" and "/git/ref/" in p: return httpx.Response(200, json={"object": {"sha": "a" * 40}})
        if m == "GET" and "/contents/" in p: return httpx.Response(404, json={})
        if m == "GET": return httpx.Response(200, json={"default_branch": "main"})
        if m == "POST" and p.endswith("/pulls"): return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/x/pull/7"})
        return httpx.Response(201, json={})


def mk(dry_run=False, **kw):
    net = Net(); calls = {"token": 0}
    def tp(): calls["token"] += 1; return "SECRET-TOKEN-VALUE"
    a = GitHubAdapter(tp, GitHubGuard(REPO, dry_run=dry_run, **kw), client=httpx.Client(transport=httpx.MockTransport(net)))
    return a, net, calls


@pytest.mark.parametrize("m,path,body", [
    ("GET", "/repos/someone-else/repo", None), ("GET", "/repos/aadhi0612/other", None), ("GET", "/repos/aadhi0612/vulnerabilitiesX", None),
    ("GET", "/user", None), ("POST", "/graphql", {}), ("GET", "/orgs/aadhi0612/repos", None),
    ("DELETE", f"/repos/{REPO}/contents/a.txt", {"branch": BR}), ("DELETE", f"/repos/{REPO}/git/refs/heads/{BR}", None),
    ("PATCH", f"/repos/{REPO}/git/refs/heads/main", {"force": True}), ("PATCH", f"/repos/{REPO}", {"private": False}),
    ("PUT", f"/repos/{REPO}/pulls/7/merge", {}), ("POST", f"/repos/{REPO}/merges", {}), ("POST", f"/repos/{REPO}/pulls/7/merge", {}),
    ("POST", f"/repos/{REPO}/actions/workflows/x/dispatches", {}), ("PUT", f"/repos/{REPO}/actions/secrets/X", {}),
    ("POST", f"/repos/{REPO}/hooks", {}), ("PUT", f"/repos/{REPO}/collaborators/x", {}), ("PATCH", f"/repos/{REPO}/pulls/7", {"state": "closed"}),
    ("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/heads/main", "sha": "a"}),                       # branch main
    ("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/heads/feature/x", "sha": "a"}),
    ("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/tags/v1", "sha": "a"}),
    ("PUT", f"/repos/{REPO}/contents/a.txt", {"branch": "main", "message": "m", "content": "e"}),        # push to main
    ("PUT", f"/repos/{REPO}/contents/.github/workflows/x.yml", {"branch": BR, "message": "m", "content": "e"}),
    ("PUT", f"/repos/{REPO}/contents/a.txt", {"branch": BR, "message": "m", "content": "e", "committer": {}}),
    ("POST", f"/repos/{REPO}/pulls", {"title": "t", "head": "main", "base": "main"}),
    ("POST", f"/repos/{REPO}/pulls", {"title": "t", "head": BR, "base": "release"}),
    ("POST", f"/repos/{REPO}/issues/99/comments", {"body": "x"}),                                         # not our PR
    ("GET", f"/repos/{REPO}/contents/../../../etc/passwd", None),
])
def test_forbidden_requests_raise_before_any_io(m, path, body):
    a, net, calls = mk()
    with pytest.raises(GuardViolation): a.request(m, path, json=body)
    assert net.reqs == [] and calls["token"] == 0


def test_branch_name_pattern_is_strict():
    g = GitHubGuard(REPO)
    for ok in ("remediation/abcdef12-pip-direct-simple", "remediation/0123abcd-x"): assert g.authorize("POST", f"/repos/{REPO}/git/refs", {"ref": f"refs/heads/{ok}", "sha": "a"}) == "write"
    for bad in ("remediation/xyz-case", "remediation/abcdef12", "remediation/abcdef12-", "remediation/ABCDEF12-x", "remediation/abcdef12-x/../main", "other/abcdef12-x"):
        with pytest.raises(GuardViolation): g.authorize("POST", f"/repos/{REPO}/git/refs", {"ref": f"refs/heads/{bad}", "sha": "a"})


def test_allowed_flow_end_to_end_live_mode_and_only_allowed_endpoints_are_used():
    a, net, calls = mk()
    base, sha = a.default_branch_sha(REPO)
    a.push_branch(REPO, BR, {"fixtures/python/x/requirements.txt": "a==1\n"}, sha, "msg")
    pr = a.open_pull_request(REPO, BR, "main", "t", "b")
    assert pr.number == 7 and a.guard.created_prs == {7}
    methods = {m for m, _ in net.reqs}; assert methods <= {"GET", "POST", "PUT"}
    assert not any("merge" in p or "/hooks" in p for _, p in net.reqs)
    a.request("POST", f"/repos/{REPO}/issues/7/comments", json={"body": "evidence"})       # own PR: allowed
    assert a.guard.writes == 4        # ref + file + PR + comment


def test_dry_run_is_default_sends_nothing_and_never_touches_the_token():
    g = GitHubGuard(REPO); assert g.dry_run is True
    net, calls = Net(), {"t": 0}
    a = GitHubAdapter(lambda: calls.__setitem__("t", 1) or "tok", g, client=httpx.Client(transport=httpx.MockTransport(net)))
    base, sha = a.default_branch_sha(REPO)
    a.push_branch(REPO, BR, {"f.txt": "x"}, sha, "m"); pr = a.open_pull_request(REPO, BR, "main", "t", "b")
    assert net.reqs == [] and calls["t"] == 0 and pr.url.startswith("dry-run://")
    assert [p["method"] for p in g.planned].count("PUT") == 1 and any(p["method"] == "POST" for p in g.planned)


def test_write_budget_is_capped_at_20_and_cannot_be_raised():
    with pytest.raises(ValueError): GitHubGuard(REPO, max_writes=21)
    with pytest.raises(ValueError): GitHubGuard(REPO, max_open_prs=11)
    a, net, _ = mk()
    for i in range(20): a.request("PUT", f"/repos/{REPO}/contents/f{i}.txt", json={"branch": BR, "message": "m", "content": "e"})
    n = len(net.reqs)
    with pytest.raises(GuardViolation, match="budget"): a.request("PUT", f"/repos/{REPO}/contents/f20.txt", json={"branch": BR, "message": "m", "content": "e"})
    assert len(net.reqs) == n and a.guard.writes == 20


def test_open_pr_cap_is_10():
    net = Net()
    def h(req):
        if req.method == "GET" and req.url.path.endswith("/pulls"):
            return httpx.Response(200, json=[] if "head=" in str(req.url) else [{"number": i} for i in range(10)])
        return net(req)
    a = GitHubAdapter(lambda: "t", GitHubGuard(REPO, dry_run=False), client=httpx.Client(transport=httpx.MockTransport(h)))
    with pytest.raises(GuardViolation, match="open PR cap"): a.open_pull_request(REPO, BR, "main", "t", "b")
    assert not any(m == "POST" for m, _ in net.reqs)


def test_adapter_requires_a_guard_and_blocks_other_repos_at_every_entry_point():
    with pytest.raises(TypeError): GitHubAdapter(lambda: "t", None)
    a, net, _ = mk()
    for fn in (lambda: a.get_repo("evil/repo"), lambda: a.default_branch_sha("evil/repo"), lambda: a.push_branch("evil/repo", BR, {"a": "b"}, "s", "m"),
               lambda: a.open_pull_request("evil/repo", BR, "main", "t", "b")):
        with pytest.raises(GuardViolation): fn()
    with pytest.raises(GuardViolation): a.push_branch(REPO, BR, {"a": None}, "s", "m")      # deletion unsupported
    assert net.reqs == []


def test_token_never_logged_or_in_reprs(caplog):
    a, net, calls = mk()
    caplog.set_level(logging.DEBUG)
    a.get_repo(REPO)
    try: a.request("DELETE", f"/repos/{REPO}/x")
    except GuardViolation as e: msg = str(e)
    assert "SECRET-TOKEN-VALUE" not in caplog.text + msg + repr(a.guard) + repr(a.__dict__.get("guard"))


def test_adapter_source_has_no_forbidden_verbs():
    import pathlib, remediation.scm.github as g
    src = pathlib.Path(g.__file__).read_text()
    for forbidden in ('"DELETE"', '"PATCH"', "/merge", "force", "/hooks", "/actions", "/graphql", "/orgs"): assert forbidden not in src


def test_cli_testbed_is_dry_run_without_live_and_never_reads_the_token(tmp_path, monkeypatch, capsys):
    """`--live` is required for any write. Without it: planned writes only, secrets store never touched."""
    from remediation import cli, testbed as T
    rows = [{"case": "python/pip-direct-simple", "expected": "verified", "got": "verified", "outcome_match": True, "version_match": True, "expected_version": "1", "chosen": "1",
             "ecosystem": "PyPI", "package": "p", "pinned": "0", "seconds": 0,
             "evidence": {"outcome": "verified", "versions": {"p": {"from": "0", "to": "1"}}, "changed_files": {"requirements.txt": "p==1\n"}, "plan": [], "gates": [], "confidence": "high", "diff": ""}}]
    monkeypatch.setattr(T, "run_cases", lambda *a, **k: rows)
    touched = []
    monkeypatch.setattr(cli, "provider_from_env", lambda: touched.append(1))
    (tmp_path / "fixtures").mkdir(); (tmp_path / "fixtures/EXPECTED.json").write_text("{}")
    assert cli.main(["testbed", "--repo", str(tmp_path), "--report-dir", str(tmp_path / "out")]) == 0
    prs = json.loads((tmp_path / "out/prs.json").read_text())
    assert prs["live"] is False and touched == [] and prs["prs"][0]["url"].startswith("dry-run://")
    assert any(p["method"] == "PUT" and p["path"].startswith("/repos/aadhi0612/vulnerabilities/contents/fixtures/python/pip-direct-simple/") for p in prs["planned"])
    assert all(p["body"].get("branch", "remediation/").startswith("remediation/") for p in prs["planned"] if p["method"] != "GET")


def test_no_pr_for_a_case_whose_own_package_was_not_fixed():
    from remediation import testbed as T
    a = GitHubAdapter(lambda: "t", GitHubGuard(REPO), client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    rows = [{"case": "dotnet/x", "version_match": False, "evidence": {"outcome": "verified", "versions": {}, "changed_files": {}}}]
    assert T.open_prs(rows, __import__("pathlib").Path("."), a, max_prs=5, log=lambda *_: None) == []
