# ruff: noqa: F811  (pytest fixtures imported from sibling test modules)
"""Repository connections end to end: /v1/scm/connections (session + CSRF, roles, repo_limit, cross-tenant isolation),
write-only token storage, the private-repo 409, the patch export, a connection's own adapter opening a PR (mocked
HTTP), and the branded login-failure page. Network is always injected: DNS answers, provider probes and git.

The API cases run on the Postgres-backed `w` fixture; the Service cases run on every backend (memory, Postgres,
DynamoDB Local when Docker is available) through test_ports_wiring_service's `W`.
"""
import logging
import shutil
import subprocess
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from remediation import connections as C
from remediation.scm.probe import ScmNet
from remediation.secrets import MemorySecretStore, scm_secret_name
from remediation.service import PrivateRepoUnsupported, PrUnavailable
from conftest import REPOS
from test_metering_flow import w, person, drain  # noqa: F401  (fixture + helpers)
from test_ports_wiring_service import W, person as wperson, drain as wdrain  # noqa: F401
from test_sessions_api import callback, start_login

TOKEN = "glpat-TOPSECRET-0123456789"


def fake_net(visibility="public", status=None, dns=("140.82.112.3",), repo="py-yamlish", calls=None):
    """Probe answers `visibility` for every provider; git clone copies a fixture repo; ls-remote follows visibility."""
    calls = calls if calls is not None else []

    def http(req):
        calls.append(("http", str(req.url), dict(req.headers)))
        if status: return httpx.Response(status, json={})
        return httpx.Response(200, json={"private": visibility == "private", "is_private": visibility == "private",
                                         "visibility": visibility})

    def run(argv, **kw):
        calls.append(("git", argv, kw.get("env")))
        if "clone" in argv:
            shutil.copytree(REPOS / repo, argv[-1])
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0 if visibility == "public" else 128, "",
                                           "" if visibility == "public" else "fatal: Authentication failed")
    return ScmNet(resolver=lambda h: list(dns), http=httpx.Client(transport=httpx.MockTransport(http)), run=run)


@pytest.fixture()
def wc(w):
    w.svc.scm_net = fake_net()
    w.svc.secret_store = MemorySecretStore()
    return w


def post(p, body):
    return p.c.post("/v1/scm/connections", json=body)


# ---- connect: every provider, public repos, no token
@pytest.mark.parametrize("provider,repo,key", [
    ("github", "https://github.com/Octo/Demo-{u}", "octo/demo-{u}"),
    ("gitlab", "group/sub/demo-{u}", "gitlab.com/group/sub/demo-{u}"),
    ("bitbucket", "ws/demo-{u}", "bitbucket.org/ws/demo-{u}"),
    ("azure", "https://dev.azure.com/org/Proj/_git/demo-{u}", "dev.azure.com/org/proj/demo-{u}"),
    ("git", "https://git.example.org/team/demo-{u}.git", "git.example.org/team/demo-{u}"),
])
def test_connect_public_repo_for_every_provider(wc, provider, repo, key):
    u = uuid.uuid4().hex[:6]
    a = person(wc)
    r = post(a, {"provider": provider, "repo": repo.format(u=u)})
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["provider"] == provider and c["repo"] == key.format(u=u) and c["visibility"] == "public"
    assert c["token"] is False and c["pr"] == "patch" and c["fix_jobs"] is True
    listed = a.c.get("/v1/scm/connections").json()
    assert [x["id"] for x in listed] == [c["id"]]
    proj = a.c.get("/api/projects").json()[0]
    assert proj["scm_provider"] == provider and proj["params"]["scm"]["provider"] == provider
    # re-connecting the same repository is the same connection (no second repo counted)
    assert post(a, {"provider": provider, "repo": repo.format(u=u)}).json()["id"] == c["id"]


@pytest.mark.parametrize("body,field,code", [
    ({"provider": "github", "repo": "https://127.0.0.1/a/b"}, "repo", "invalid_repo"),
    ({"provider": "git", "repo": "https://169.254.169.254/latest/meta-data"}, "repo", "invalid_repo"),
    ({"provider": "git", "repo": "https://user:pw@git.example.org/a/b"}, "repo", "invalid_repo"),
    ({"provider": "git", "repo": "http://git.example.org/a/b"}, "repo", "invalid_repo"),
    ({"provider": "gitlab", "repo": "g/p", "host": "gitlab.internal.example"}, "host", "invalid_repo"),
    ({"provider": "github", "repo": "a/b", "host": "evil.example"}, "host", "invalid_host"),
    ({"provider": "svn", "repo": "a/b"}, "provider", "invalid_provider"),
    ({"provider": "github", "repo": 5}, "repo", "invalid_repo"),
])
def test_connect_refuses_bad_input_with_a_human_message(wc, body, field, code):
    a = person(wc)
    r = post(a, body)
    assert r.status_code == 422 and r.json()["error"] == code and r.json()["field"] == field, r.text
    assert r.json()["detail"] and "{" not in r.json()["detail"]
    assert a.c.get("/v1/scm/connections").json() == []


def test_dns_to_a_private_address_is_refused_before_any_probe(wc):
    calls = []
    wc.svc.scm_net = fake_net(dns=("10.0.0.7",), calls=calls)
    a = person(wc)
    r = post(a, {"provider": "git", "repo": "https://git.example.org/a/b"})
    assert r.status_code == 422 and "private or internal" in r.json()["detail"]
    assert calls == []


def test_private_repo_needs_a_token_and_then_refuses_scans_and_jobs_with_409(wc):
    wc.svc.scm_net = fake_net(visibility="private")
    a = person(wc)
    r = post(a, {"provider": "github", "repo": f"o/priv-{uuid.uuid4().hex[:6]}"})
    assert r.status_code == 422 and r.json()["error"] == "private_needs_token"
    r = post(a, {"provider": "github", "repo": f"o/priv-{uuid.uuid4().hex[:6]}", "token": TOKEN})
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["visibility"] == "private" and c["token"] is True and c["pr"] == "enabled" and c["fix_jobs"] is False
    scan = a.c.post(f"/api/projects/{c['id']}/scan")
    assert scan.status_code == 409 and scan.json()["error"] == "private_repo_unsupported"
    assert "not enabled on this server" in scan.json()["detail"]
    job = a.c.post("/api/jobs", json={"project_id": c["id"], "idempotency_key": uuid.uuid4().hex})
    assert job.status_code == 409 and job.json()["error"] == "private_repo_unsupported"


def test_legacy_projects_route_cannot_rewrite_the_server_owned_block(wc):
    wc.svc.scm_net = fake_net(visibility="private")
    a = person(wc)
    c = post(a, {"provider": "github", "repo": f"o/p-{uuid.uuid4().hex[:6]}", "token": TOKEN}).json()
    forged = {"provider": "git", "host": "169.254.169.254", "repo_id": "x", "visibility": "public", "token": True}
    r = a.c.post("/api/projects", json={"name": "x", "repo": c["repo"], "params": {"scm": forged, "policy": {}}})
    assert r.status_code == 201 and r.json()["id"] == c["id"]
    after = next(p for p in a.c.get("/api/projects").json() if p["id"] == c["id"])
    assert after["params"]["scm"]["visibility"] == "private" and after["params"]["scm"]["provider"] == "github"
    assert a.c.post(f"/api/projects/{c['id']}/scan").status_code == 409


def test_legacy_projects_route_cannot_plant_a_connection_block_on_a_new_repo(wc):
    a = person(wc)
    forged = {"provider": "git", "host": "169.254.169.254", "repo_id": "latest/meta-data", "visibility": "public", "token": True}
    r = a.c.post("/api/projects", json={"name": "x", "repo": f"o/new-{uuid.uuid4().hex[:6]}", "params": {"scm": forged}})
    assert r.status_code == 201
    p = next(p for p in a.c.get("/api/projects").json() if p["id"] == r.json()["id"])
    assert "scm" not in p["params"] and p["scm_provider"] == "github"


# ---- tokens: write-only, never echoed / logged / audited
def test_token_is_write_only_and_never_leaks(wc, caplog):
    a = person(wc)
    with caplog.at_level(logging.DEBUG):
        r = post(a, {"provider": "gitlab", "repo": f"g/p-{uuid.uuid4().hex[:6]}", "token": TOKEN})
        assert r.status_code == 201
        cid = r.json()["id"]
        bodies = [r.text, a.c.get("/v1/scm/connections").text, a.c.get("/api/projects").text]
        rot = a.c.post(f"/v1/scm/connections/{cid}/token", json={"token": TOKEN + "-v2"})
        assert rot.status_code == 200
        bodies.append(rot.text)
        # FastAPI's own 422 would echo the body: these routes parse by hand, so a bad request never returns the token
        bodies.append(post(a, {"provider": "gitlab", "token": TOKEN}).text)
        bodies.append(post(a, {"provider": "gitlab", "repo": ["x"], "token": TOKEN}).text)
        bodies.append(a.c.post(f"/v1/scm/connections/{cid}/token", json={"token": "short"}).text)
    for b in bodies:
        assert TOKEN not in b
    assert TOKEN not in caplog.text
    name = scm_secret_name(a.tenant, cid)
    assert name == f"remediation/tenants/{a.tenant}/scm/{cid}"
    assert wc.svc.secret_store.get(name) == TOKEN + "-v2"           # rotate = replace
    with wc.db.tenant(a.tenant) as c:                 # RLS: a tenant's audit rows are visible in its own session
        rows = c.execute(text("SELECT action, detail::text FROM audit_log WHERE resource = :r"), {"r": cid}).all()
    actions = {r[0] for r in rows}
    assert {"scm.connect", "scm.token_set", "scm.token_rotate"} <= actions
    assert all(TOKEN not in (r[1] or "") and "-v2" not in (r[1] or "") for r in rows)
    assert a.c.delete(f"/v1/scm/connections/{cid}").status_code == 204
    with pytest.raises(KeyError):
        wc.svc.secret_store.get(name)                               # disconnect removed the secret
    assert a.c.get("/v1/scm/connections").json() == []


def test_token_storage_off_is_a_clear_503(wc):
    wc.svc.secret_store = None
    a = person(wc)
    r = post(a, {"provider": "gitlab", "repo": f"g/p-{uuid.uuid4().hex[:6]}", "token": TOKEN})
    assert r.status_code == 503 and r.json()["error"] == "token_storage_unavailable" and TOKEN not in r.text


def test_any_git_takes_no_token(wc):
    a = person(wc)
    c = post(a, {"provider": "git", "repo": f"https://git.example.org/a/b-{uuid.uuid4().hex[:6]}"}).json()
    r = a.c.post(f"/v1/scm/connections/{c['id']}/token", json={"token": TOKEN})
    assert r.status_code == 409 and r.json()["error"] == "no_pr_api"


# ---- session, CSRF, roles, tenants
def test_routes_need_a_browser_session_and_csrf(wc):
    a = person(wc)
    anon = TestClient(wc.app, base_url="https://wb.test", raise_server_exceptions=False)
    assert anon.get("/v1/scm/connections").status_code == 401
    no_csrf = {k: v for k, v in a.c.headers.items() if k.lower() != "x-csrf-token"}
    r = a.c.post("/v1/scm/connections", json={"provider": "github", "repo": "o/r"}, headers={**no_csrf, "x-csrf-token": "bad"})
    assert r.status_code == 403


def _org_member(w, owner, role):
    org = w.acc.create_org(owner.aid, "org-" + uuid.uuid4().hex[:6])
    c = TestClient(w.app, base_url=owner.c.base_url, raise_server_exceptions=False)
    email = f"m-{uuid.uuid4().hex[:8]}@example.com"
    env = {"api": c, "idp_http": w.idp_http}
    assert callback(env, start_login(env, email=email)).status_code == 303
    me = c.get("/auth/me")
    c.headers["x-csrf-token"] = me.headers["x-csrf-token"]
    w.acc.accept_invite(me.json()["account"]["id"], w.acc.invite(org, owner.aid, email, role))
    c.headers["x-tenant-id"] = org
    owner_h = {"x-tenant-id": org}
    return org, c, owner_h


def test_roles_member_and_viewer_cannot_connect_or_manage_tokens(wc):
    owner = person(wc)
    org, member, owner_h = _org_member(wc, owner, "member")
    made = owner.c.post("/v1/scm/connections", json={"provider": "gitlab", "repo": f"g/p-{uuid.uuid4().hex[:6]}"}, headers=owner_h)
    assert made.status_code == 201, made.text
    cid = made.json()["id"]
    assert member.get("/v1/scm/connections").status_code == 200                    # read is fine
    assert member.post("/v1/scm/connections", json={"provider": "github", "repo": "o/r"}).status_code == 403
    assert member.post(f"/v1/scm/connections/{cid}/token", json={"token": TOKEN}).status_code == 403
    assert member.delete(f"/v1/scm/connections/{cid}").status_code == 403
    assert owner.c.post(f"/v1/scm/connections/{cid}/token", json={"token": TOKEN}, headers=owner_h).status_code == 200


def test_tenant_b_cannot_read_rotate_or_delete_tenant_a_connections(wc):
    a, b = person(wc), person(wc)
    cid = post(a, {"provider": "gitlab", "repo": f"g/p-{uuid.uuid4().hex[:6]}", "token": TOKEN}).json()["id"]
    assert b.c.get("/v1/scm/connections").json() == []
    assert b.c.post(f"/v1/scm/connections/{cid}/token", json={"token": "x" * 20}).status_code == 404
    assert b.c.delete(f"/v1/scm/connections/{cid}").status_code == 404
    assert b.c.post(f"/v1/scm/connections/{cid}/token", json={"token": "x" * 20}, headers={"x-tenant-id": a.tenant}).status_code == 403
    assert wc.svc.secret_store.get(scm_secret_name(a.tenant, cid)) == TOKEN    # untouched
    assert [c["id"] for c in a.c.get("/v1/scm/connections").json()] == [cid]


def test_repo_limit_is_honoured(wc):
    a = person(wc)                                    # Hatchling: 3 repos
    for i in range(3):
        assert post(a, {"provider": "bitbucket", "repo": f"ws/r{i}-{uuid.uuid4().hex[:6]}"}).status_code == 201
    r = post(a, {"provider": "bitbucket", "repo": f"ws/r4-{uuid.uuid4().hex[:6]}"})
    assert r.status_code in (402, 403) and r.json()["error"] == "repo_limit", r.text


# ---- patch export + a connection's own adapter
def _verified_job(wc, a, provider="gitlab", repo=None, token=None):
    body = {"provider": provider, "repo": repo or f"group/demo-{uuid.uuid4().hex[:6]}"}
    if token: body["token"] = token
    c = post(a, body).json()
    jid = a.c.post("/api/jobs", json={"project_id": c["id"], "idempotency_key": uuid.uuid4().hex}).json()["job_id"]
    job = drain(wc, a.tenant, jid)
    assert job["outcome"] == "verified", job
    return c, jid, job


def test_public_connection_clones_anonymously_and_exports_a_git_apply_patch(wc, tmp_path):
    calls = []
    wc.svc.scm_net = fake_net(calls=calls)
    a = person(wc)
    c, jid, job = _verified_job(wc, a)
    clone = [x for x in calls if x[0] == "git" and "clone" in x[1]][0]
    assert clone[1][-2] == f"https://gitlab.com/{c['repo_id']}.git" and "http.followRedirects=false" in clone[1]
    assert not any("authorization" in str(x).lower() or TOKEN in str(x) for x in calls)
    assert a.c.post(f"/api/jobs/{jid}/open-pr").status_code in (403, 409)        # not approved yet
    assert a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": True}).status_code == 200
    r = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert r.status_code == 409 and r.json()["error"] == "pr_unavailable" and "patch" in r.json()["detail"]
    p = a.c.get(f"/api/jobs/{jid}/patch")
    assert p.status_code == 200 and "attachment" in p.headers["content-disposition"] and ".patch" in p.headers["content-disposition"]
    assert "git apply" in p.text
    # the patch really applies to the original repository and reproduces the verified files
    work = tmp_path / "apply"; shutil.copytree(REPOS / "py-yamlish", work)
    (tmp_path / "x.patch").write_text(p.text)
    res = subprocess.run(["git", "apply", "-v", str(tmp_path / "x.patch")], cwd=work, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    for f, content in job["result"]["changed_files"].items():
        assert (work / f).read_text() == content
    other = person(wc)
    assert other.c.get(f"/api/jobs/{jid}/patch").status_code == 404                 # tenant-scoped


def test_connection_token_opens_a_gitlab_merge_request_via_its_own_adapter(wc):
    seen = []

    def gitlab(req):
        seen.append(req)
        path = req.url.path
        if req.method == "GET" and path.endswith("/repository/branches/main"): return httpx.Response(200, json={"commit": {"id": "a" * 40}})
        if req.method == "GET" and "/repository/files/" in path: return httpx.Response(404, json={})
        if req.method == "GET" and path.endswith("/merge_requests"): return httpx.Response(200, json=[])
        if req.method == "GET": return httpx.Response(200, json={"default_branch": "main"})
        if path.endswith("/merge_requests"): return httpx.Response(201, json={"iid": 9, "web_url": "https://gitlab.com/x/-/merge_requests/9"})
        return httpx.Response(201, json={})
    wc.svc.scm_http = httpx.Client(transport=httpx.MockTransport(gitlab))
    a = person(wc)
    c, jid, _ = _verified_job(wc, a, token=TOKEN)
    assert a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": True}).status_code == 200
    r = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert r.status_code == 200, r.text
    assert r.json()["url"].endswith("/merge_requests/9")
    enc = c["repo_id"].replace("/", "%2F")
    assert seen and all(q.url.raw_path.decode().startswith(f"/api/v4/projects/{enc}") for q in seen)
    assert all(q.headers["authorization"] == f"Bearer {TOKEN}" for q in seen)


def test_provider_failure_turns_into_a_patch_offer_without_the_token(wc):
    wc.svc.scm_http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(401, text=f"bad token {TOKEN}")))
    a = person(wc)
    _, jid, _ = _verified_job(wc, a, token=TOKEN)
    a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": True})
    r = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert r.status_code == 409 and r.json()["error"] == "pr_unavailable" and TOKEN not in r.text
    assert a.c.get(f"/api/jobs/{jid}/patch").status_code == 200


# ---- service level, every backend (memory, Postgres, DynamoDB Local)
def test_connections_on_every_backend(W):
    W.svc.scm_net = fake_net(visibility="private")
    W.svc.secret_store = MemorySecretStore()
    p = wperson(W)
    c = C.connect(W.svc, p.tenant, "u", p.aid, "bitbucket", f"ws/r-{uuid.uuid4().hex[:6]}", token=TOKEN)
    assert c["visibility"] == "private" and c["token"] is True
    assert [x["id"] for x in C.list_connections(W.svc, p.tenant)] == [c["id"]]
    with pytest.raises(PrivateRepoUnsupported):
        W.svc.submit(p.tenant, c["id"], "u", uuid.uuid4().hex, account_id=p.aid)
    C.set_token(W.svc, p.tenant, "u", c["id"], TOKEN + "x")
    assert W.svc.secret_store.get(scm_secret_name(p.tenant, c["id"])) == TOKEN + "x"
    C.disconnect(W.svc, p.tenant, "u", c["id"])          # no jobs: every backend removes it
    assert C.list_connections(W.svc, p.tenant) == []
    with pytest.raises(KeyError):
        W.svc.secret_store.get(scm_secret_name(p.tenant, c["id"]))
    # the repo slot is free again (count_owned counts project rows)
    C.connect(W.svc, p.tenant, "u", p.aid, "bitbucket", f"ws/again-{uuid.uuid4().hex[:6]}", token=TOKEN)


def test_no_token_connection_raises_pr_unavailable(W):
    W.svc.scm_net = fake_net()
    W.svc.secret_store = MemorySecretStore()
    p = wperson(W)
    c = C.connect(W.svc, p.tenant, "u", p.aid, "azure", f"org/proj/r-{uuid.uuid4().hex[:6]}")
    proj = W.svc._project(p.tenant, c["id"])
    with pytest.raises(PrUnavailable):
        W.svc._pr_adapter(p.tenant, proj)


# ---- login failure page (/auth/callback)
HTML = {"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def _cb(w, accept=None, **kw):
    c = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    env = {"api": c, "idp_http": w.idp_http}
    url = start_login(env, **kw)
    parts = url.split("?", 1)
    return c.get("/auth/callback?" + parts[1], headers=accept or {}, follow_redirects=False)


def test_unverified_email_gets_a_branded_page_for_browsers_and_json_for_clients(w):
    r = _cb(w, HTML, verified="false")
    assert r.status_code == 403 and "text/html" in r.headers["content-type"]
    t = r.text
    assert "Verify your email address first" in t and "Check your inbox for the verification code" in t
    assert 'href="/auth/login"' in t and "Back to sign in" in t and 'href="/docs/troubleshooting/"' in t
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in t and 'id="theme-init"' in t
    assert "/static/app.css?v=" in t and "<script>" not in t.replace('<script id="theme-init">', "")
    assert "__Host-oidc=" in r.headers.get("set-cookie", "")                       # state cookie still cleared
    j = _cb(w, {"accept": "application/json"}, verified="false")
    assert j.status_code == 403 and j.json() == {"error": "login_failed", "detail": "email address is not verified"}
    assert _cb(w, None, verified="false").json()["error"] == "login_failed"         # */* keeps JSON


def test_expired_state_page_says_start_again(w):
    c = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = c.get("/auth/callback?code=x&state=y", headers=HTML)
    assert r.status_code == 400 and "Your sign-in link expired" in r.text and "Start again" in r.text


def test_login_page_escapes_and_handles_unknown_details():
    from remediation.api.login_error import page
    t = page(400, "<script>alert(1)</script>")
    assert "<script>alert" not in t and "&lt;script&gt;" in t and "We couldn" in t
    t = page(403, "email address is not verified", verify_url="https://auth.example.com/confirm?x=1&y=2")
    assert 'href="https://auth.example.com/confirm?x=1&amp;y=2"' in t and "Enter or resend the code" in t
    t = page(429, "too many failed logins, try again later")
    assert "Too many sign-in attempts" in t


def test_api_lambda_may_manage_scm_secrets_but_the_fix_job_role_may_not():
    from pathlib import Path
    infra = Path(__file__).resolve().parents[2] / "infra" / "mvp"
    api = (infra / "lambda.tf").read_text()
    assert "secret:remediation/tenants/*/scm/*" in api
    for action in ("CreateSecret", "PutSecretValue", "DeleteSecret", "DescribeSecret", "TagResource"):
        assert f"secretsmanager:{action}" in api
    cb = (infra / "codebuild.tf").read_text()
    assert "/scm/" not in cb and "tenants/*" not in cb                              # Ruling 31: never in the build
