"""GitLab / Bitbucket Cloud / Azure DevOps adapters (BETA) against mocked HTTP shaped like the vendors' documented
request/response bodies (no live account). Also: the per-connection guard, retries, error handling, token redaction."""
import base64
import json
import logging
from urllib.parse import parse_qs, unquote

import httpx
import pytest

from remediation.scm.azure import AzureDevOpsAdapter
from remediation.scm.bitbucket import BitbucketAdapter
from remediation.scm.gitlab import GitLabAdapter
from remediation.scm.guard import ConnectionGuard, GuardViolation
from remediation.scm.rest import ScmError

TOKEN = "glpat-SECRET-abc123XYZ"
BRANCH = "remediation/0123abcd-demo"
SHA = "a" * 40
FILES = {"requirements.txt": "pyyaml==6.0.1\n", "sub/poetry.lock": "x"}


class Fake:
    """Routes (method, path-suffix) -> response; records every request."""
    def __init__(self, routes):
        self.routes, self.seen = routes, []

    def __call__(self, req: httpx.Request):
        self.seen.append(req)
        path = unquote(req.url.raw_path.decode().split("?")[0])
        for (m, suffix), resp in self.routes.items():
            if req.method == m and path.endswith(suffix):
                return resp(req) if callable(resp) else resp
        return httpx.Response(404, json={"message": "404 Not Found"})

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self))

    def body(self, i):
        return json.loads(self.seen[i].content)


def _gl(fake, **kw):
    return GitLabAdapter(lambda: TOKEN, ConnectionGuard("gitlab", "group/proj"), client=fake.client(), sleep=lambda s: None, **kw)


def test_gitlab_happy_path_matches_documented_shapes():
    created = {}
    fake = Fake({
        ("GET", "/api/v4/projects/group/proj"): httpx.Response(200, json={"id": 7, "default_branch": "main", "visibility": "public"}),
        ("GET", "/repository/branches/main"): httpx.Response(200, json={"name": "main", "commit": {"id": SHA}}),
        ("POST", "/repository/branches"): httpx.Response(201, json={"name": BRANCH}),
        ("GET", "/repository/files/requirements.txt"): httpx.Response(200, json={"file_path": "requirements.txt"}),
        ("POST", "/repository/commits"): lambda r: created.setdefault("c", httpx.Response(201, json={"id": "b" * 40})),
        ("GET", "/merge_requests"): httpx.Response(200, json=[]),
        ("POST", "/merge_requests"): httpx.Response(201, json={"iid": 12, "web_url": "https://gitlab.com/group/proj/-/merge_requests/12"}),
    })
    a = _gl(fake)
    base, sha = a.default_branch_sha("group/proj")
    assert (base, sha) == ("main", SHA) and a.guard.base_branch == "main"
    a.push_branch("group/proj", BRANCH, FILES, sha, "msg")
    pr = a.open_pull_request("group/proj", BRANCH, "main", "title", "body")
    assert pr.number == 12 and pr.created and pr.url.endswith("/merge_requests/12")
    # every request: the project's own API prefix (encoded path id), Bearer authorization, never another repo
    for r in fake.seen:
        assert r.url.raw_path.decode().startswith("/api/v4/projects/group%2Fproj")
        assert r.headers["authorization"] == f"Bearer {TOKEN}" and "private-token" not in r.headers and r.url.host == "gitlab.com"
    commit = next(json.loads(r.content) for r in fake.seen if r.url.path.endswith("/repository/commits"))
    assert commit["branch"] == BRANCH and {x["action"] for x in commit["actions"]} == {"update", "create"}
    mr = next(json.loads(r.content) for r in fake.seen if r.method == "POST" and r.url.path.endswith("/merge_requests"))
    assert mr == {"source_branch": BRANCH, "target_branch": "main", "title": "title", "description": "body"}


def test_gitlab_reuses_existing_branch_and_mr():
    fake = Fake({
        ("POST", "/repository/branches"): httpx.Response(400, json={"message": "Branch already exists"}),
        ("POST", "/repository/commits"): httpx.Response(201, json={"id": "c"}),
        ("GET", "/merge_requests"): httpx.Response(200, json=[{"iid": 3, "web_url": "https://gitlab.com/x/-/merge_requests/3"}]),
    })
    a = _gl(fake)
    a.guard.base_branch = "main"
    a.push_branch("group/proj", BRANCH, {"a.txt": "x"}, SHA, "m")
    pr = a.open_pull_request("group/proj", BRANCH, "main", "t", "b")
    assert pr.number == 3 and not pr.created


def test_self_hosted_gitlab_host():
    fake = Fake({("GET", "/api/v4/projects/group/proj"): httpx.Response(200, json={"default_branch": "main"})})
    _gl(fake, host="gitlab.example.org").get_repo("group/proj")
    assert fake.seen[0].url.host == "gitlab.example.org"


def _bb(fake):
    return BitbucketAdapter(lambda: TOKEN, ConnectionGuard("bitbucket", "ws/repo"), client=fake.client(), sleep=lambda s: None)


def test_bitbucket_happy_path_matches_documented_shapes():
    fake = Fake({
        ("GET", "/2.0/repositories/ws/repo"): httpx.Response(200, json={"mainbranch": {"name": "main"}, "is_private": False}),
        ("GET", "/refs/branches/main"): httpx.Response(200, json={"name": "main", "target": {"hash": SHA}}),
        ("POST", "/src"): httpx.Response(201),
        ("GET", "/pullrequests"): httpx.Response(200, json={"values": []}),
        ("POST", "/pullrequests"): httpx.Response(201, json={"id": 5, "links": {"html": {"href": "https://bitbucket.org/ws/repo/pull-requests/5"}}}),
    })
    a = _bb(fake)
    base, sha = a.default_branch_sha("ws/repo")
    a.push_branch("ws/repo", BRANCH, FILES, sha, "msg")
    pr = a.open_pull_request("ws/repo", BRANCH, base, "t", "b")
    assert pr.number == 5 and pr.created
    for r in fake.seen:
        assert r.url.host == "api.bitbucket.org" and r.url.path.startswith("/2.0/repositories/ws/repo")
        assert r.headers["authorization"] == f"Bearer {TOKEN}"
    src = next(r for r in fake.seen if r.url.path.endswith("/src"))
    form = parse_qs(src.content.decode())
    assert form["branch"] == [BRANCH] and form["parents"] == [SHA] and form["/requirements.txt"] == [FILES["requirements.txt"]]
    assert "files" not in form                       # the deletion field is never sent
    body = json.loads(next(r for r in fake.seen if r.method == "POST" and r.url.path.endswith("/pullrequests")).content)
    assert body["source"] == {"branch": {"name": BRANCH}} and body["destination"] == {"branch": {"name": "main"}}


def _az(fake):
    return AzureDevOpsAdapter(lambda: TOKEN, ConnectionGuard("azure", "org/My Proj/repo"), client=fake.client(), sleep=lambda s: None)


def test_azure_devops_happy_path_matches_documented_shapes():
    fake = Fake({
        ("GET", "/_apis/git/repositories/repo"): httpx.Response(200, json={"id": "g", "defaultBranch": "refs/heads/main"}),
        ("GET", "/refs"): lambda r: httpx.Response(200, json={"value": [{"name": "refs/heads/main", "objectId": SHA}]
                                                              if "heads/main" in unquote(str(r.url)) else []}),
        ("GET", "/items"): lambda r: httpx.Response(200 if "requirements.txt" in unquote(str(r.url)) else 404, json={}),
        ("POST", "/pushes"): httpx.Response(201, json={"pushId": 1}),
        ("GET", "/pullrequests"): httpx.Response(200, json={"value": []}),
        ("POST", "/pullrequests"): httpx.Response(201, json={"pullRequestId": 42}),
    })
    a = _az(fake)
    base, sha = a.default_branch_sha("org/My Proj/repo")
    assert (base, sha) == ("main", SHA)
    a.push_branch("org/My Proj/repo", BRANCH, FILES, sha, "msg")
    pr = a.open_pull_request("org/My Proj/repo", BRANCH, base, "t", "b" * 5000)
    assert pr.number == 42 and pr.url == "https://dev.azure.com/org/My%20Proj/_git/repo/pullrequest/42"
    for r in fake.seen:
        assert r.url.raw_path.decode().startswith("/org/My%20Proj/_apis/git/repositories/repo")
        assert r.url.params["api-version"] == "7.1"
        assert r.headers["authorization"] == "Basic " + base64.b64encode(f":{TOKEN}".encode()).decode()
    push = json.loads(next(r for r in fake.seen if r.url.path.endswith("/pushes")).content)
    assert push["refUpdates"] == [{"name": f"refs/heads/{BRANCH}", "oldObjectId": SHA}]
    kinds = {c["item"]["path"]: c["changeType"] for c in push["commits"][0]["changes"]}
    assert kinds == {"/requirements.txt": "edit", "/sub/poetry.lock": "add"}
    prb = json.loads(next(r for r in fake.seen if r.method == "POST" and r.url.path.endswith("/pullrequests")).content)
    assert prb["targetRefName"] == "refs/heads/main" and len(prb["description"]) == 4000


# ---- errors, retries, redaction (every adapter)
ADAPTERS = [
    (_gl, "group/proj", "/api/v4/projects/group/proj"),
    (_bb, "ws/repo", "/2.0/repositories/ws/repo"),
    (_az, "org/My Proj/repo", "/_apis/git/repositories/repo"),
]


@pytest.mark.parametrize("make,repo,suffix", ADAPTERS)
@pytest.mark.parametrize("status", [401, 403, 404])
def test_client_errors_raise_with_a_hint_and_no_token(make, repo, suffix, status, caplog):
    fake = Fake({("GET", suffix): httpx.Response(status, text=f"denied for token {TOKEN}")})
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(ScmError) as e:
            make(fake).get_repo(repo)
    assert e.value.status == status and TOKEN not in str(e.value) and "[redacted]" in str(e.value)
    assert {401: "rejected", 403: "scopes", 404: "not found"}[status] in str(e.value)
    assert len(fake.seen) == 1                      # 4xx is not retried
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("make,repo,suffix", ADAPTERS)
def test_429_and_5xx_back_off_then_succeed(make, repo, suffix, caplog):
    n = {"i": 0}
    waits = []

    def flaky(req):
        n["i"] += 1
        if n["i"] == 1: return httpx.Response(429, headers={"retry-after": "3"})
        if n["i"] == 2: return httpx.Response(502)
        return httpx.Response(200, json={"default_branch": "main", "mainbranch": {"name": "main"}, "defaultBranch": "refs/heads/main"})
    fake = Fake({("GET", suffix): flaky})
    a = make(fake); a.sleep = waits.append
    with caplog.at_level(logging.DEBUG):
        a.get_repo(repo)
    assert n["i"] == 3 and waits[0] == 3.0 and len(waits) == 2
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("make,repo,suffix", ADAPTERS)
def test_persistent_429_gives_up(make, repo, suffix):
    fake = Fake({("GET", suffix): httpx.Response(429, headers={"retry-after": "1"})})
    with pytest.raises(ScmError, match="rate limited"):
        make(fake).get_repo(repo)
    assert len(fake.seen) == 5


@pytest.mark.parametrize("make,repo,suffix", ADAPTERS)
def test_redirects_are_not_followed(make, repo, suffix):
    fake = Fake({("GET", suffix): httpx.Response(302, headers={"location": "https://evil.example/steal"})})
    with pytest.raises(ScmError, match="redirect"):
        make(fake).get_repo(repo)
    assert len(fake.seen) == 1


# ---- the per-connection guard (raises BEFORE any I/O)
@pytest.mark.parametrize("make,repo,suffix", ADAPTERS)
def test_guard_refuses_other_repos_bad_branches_deletions_ci_files(make, repo, suffix):
    fake = Fake({})
    a = make(fake)
    a.guard.base_branch = "main"
    with pytest.raises(GuardViolation): a.get_repo("someone/else" if repo.count("/") == 1 else "o/p/other")
    with pytest.raises(GuardViolation): a.push_branch(repo, "main", {"a": "x"}, SHA, "m")           # default branch
    with pytest.raises(GuardViolation): a.push_branch(repo, "feature/x", {"a": "x"}, SHA, "m")
    with pytest.raises(GuardViolation): a.push_branch(repo, BRANCH, {"a": None}, SHA, "m")          # deletion
    for ci in (".github/workflows/x.yml", ".gitlab-ci.yml", "bitbucket-pipelines.yml", "azure-pipelines.yml", "../x"):
        with pytest.raises(GuardViolation): a.push_branch(repo, BRANCH, {ci: "x"}, SHA, "m")
    with pytest.raises(GuardViolation): a.open_pull_request(repo, BRANCH, "release", "t", "b")      # not the default branch
    assert fake.seen == []


def test_guard_endpoint_allowlist_and_body_fields():
    a = _gl(Fake({}))
    a.guard.base_branch = "main"
    for method, rest, body in [("DELETE", "", None), ("PUT", "", {}), ("POST", "/members", {}), ("GET", "/../../users", None),
                               ("POST", "/repository/branches", {"branch": BRANCH, "ref": SHA, "force": True}),
                               ("POST", "/repository/commits", {"branch": BRANCH, "commit_message": "m",
                                                                "actions": [{"action": "delete", "file_path": "a"}]}),
                               ("POST", "/repository/commits", {"branch": BRANCH, "commit_message": "m", "force": True, "actions": []}),
                               ("POST", "/merge_requests", {"source_branch": BRANCH, "target_branch": "main", "title": "t",
                                                            "description": "", "merge_when_pipeline_succeeds": True})]:
        with pytest.raises(GuardViolation):
            a._request(method, rest, json=body)
    az = _az(Fake({}))
    with pytest.raises(GuardViolation, match="name the commit"):
        az._request("POST", "/pushes", json={"refUpdates": [{"name": f"refs/heads/{BRANCH}", "oldObjectId": "0" * 40}],
                                             "commits": [{"comment": "m", "changes": []}]})
    bb = _bb(Fake({}))
    with pytest.raises(GuardViolation, match="deletion"):
        bb._request("POST", "/src", data={"branch": BRANCH, "message": "m", "files": "README"})


def test_write_budget_is_enforced():
    a = _gl(Fake({("POST", "/repository/branches"): httpx.Response(201, json={})}))
    a.guard.max_writes = 2
    a._request("POST", "/repository/branches", json={"branch": BRANCH, "ref": SHA})
    a._request("POST", "/repository/branches", json={"branch": BRANCH, "ref": SHA})
    with pytest.raises(GuardViolation, match="budget"):
        a._request("POST", "/repository/branches", json={"branch": BRANCH, "ref": SHA})


def test_guard_hard_caps_and_type_checks():
    with pytest.raises(ValueError): ConnectionGuard("gitlab", "g/p", max_writes=21)
    with pytest.raises(TypeError): GitLabAdapter(lambda: TOKEN, object())
    with pytest.raises(TypeError): GitLabAdapter(lambda: TOKEN, ConnectionGuard("azure", "o/p/r"))
