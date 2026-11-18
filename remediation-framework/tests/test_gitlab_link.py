# ruff: noqa: F811  (pytest fixtures imported from sibling test modules)
"""'Continue with GitLab' (gitlab.com): the OAuth web flow (state, PKCE, single use, session binding), the 2-hour token
pair and its transparent refresh (and refresh failure), write-only token storage, the project list (paging, search),
one-click connect, cross-tenant isolation, disconnect with revoke, and creating a project from a scaffold. GitLab is a
fake httpx transport; secrets are in memory. No network."""
import json
import logging
import re
import time
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from remediation import gitlab_link as L
from remediation.scm.probe import ScmNet
from remediation.secrets import MemorySecretStore, scm_secret_name
from test_github_link import make_repo  # noqa: F401
from test_metering_flow import w, person  # noqa: F401  (fixture + helpers)
from test_scaffold import BODY, FakeRegistry, vulns_for
from test_scm_connections import _org_member

TOKEN, REFRESH = "glpat-ACCESSTOKEN0123456789abcdef", "glrt-REFRESHTOKEN0123456789abcdef"
CLIENT_ID, CLIENT_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90", "gloas-client-secret-value-0123456789"


def make_project(path, private=False, branch="main", active="2026-11-01T10:00:00.000Z", pid=None):
    ns = path.rsplit("/", 1)[0]
    return {"id": pid or (abs(hash(path)) % 90000 + 1000), "path_with_namespace": path, "name": path.split("/")[-1],
            "visibility": "private" if private else "public", "default_branch": branch, "last_activity_at": active,
            "web_url": f"https://gitlab.com/{path}", "namespace": {"id": 7, "full_path": ns, "kind": "user"},
            "archived": False, "owner": {"id": 1, "email": "LEAK"}, "runners_token": "LEAK", "http_url_to_repo": "u"}


class FakeGitLab:
    """gitlab.com's OAuth endpoints and API v4 as an httpx MockTransport. Records every request."""
    def __init__(self, user="gluser", projects=None, groups=("acme",), exists=()):
        self.user, self.groups, self.exists = user, list(groups), {e.lower() for e in exists}
        self.token, self.refresh, self.n = TOKEN, REFRESH, 0
        self.projects = projects if projects is not None else [
            make_project(f"{user}/app-{i:02d}", private=i % 5 == 0, pid=100 + i) for i in range(45)]
        self.calls, self.created, self.commits = [], [], []
        self.exchange_fail, self.refresh_fail, self.refresh_status, self.expires_in = False, False, 400, 7200
        self.client = httpx.Client(transport=httpx.MockTransport(self.handle))

    def issue(self, rotate=True):
        if rotate:
            self.n += 1
            self.token, self.refresh = f"glpat-rotated{self.n:02d}ACCESS0123456789abc", f"glrt-rotated{self.n:02d}REFRESH0123456789abc"
        return {"access_token": self.token, "refresh_token": self.refresh, "token_type": "Bearer", "expires_in": self.expires_in,
                "created_at": int(time.time()), "scope": "api read_user"}

    def handle(self, req: httpx.Request) -> httpx.Response:
        raw = req.url.raw_path.decode().split("?")[0]
        p, m = unquote(raw), req.method
        form = parse_qs(req.content.decode()) if req.content and "x-www-form-urlencoded" in req.headers.get("content-type", "") else {}
        body = json.loads(req.content) if req.content and req.headers.get("content-type", "").startswith("application/json") else None
        self.calls.append((m, str(req.url), dict(req.headers), body or {k: v[0] for k, v in form.items()}))
        if p == "/oauth/token":
            g = form.get("grant_type", [""])[0]
            if g == "authorization_code":
                if self.exchange_fail: return httpx.Response(400, json={"error": "invalid_grant"})
                return httpx.Response(200, json=self.issue(rotate=False))
            if g == "refresh_token":
                if self.refresh_status >= 500: return httpx.Response(self.refresh_status, text="upstream")
                if self.refresh_fail or form.get("refresh_token", [""])[0] != self.refresh:
                    return httpx.Response(400, json={"error": "invalid_grant", "error_description": "LEAKY"})
                return httpx.Response(200, json=self.issue())
        if p == "/oauth/revoke": return httpx.Response(200, json={})
        if not p.startswith("/api/v4/"): return httpx.Response(404, json={})
        p = p[len("/api/v4"):]
        if req.headers.get("authorization") != f"Bearer {self.token}": return httpx.Response(401, json={"message": "401 Unauthorized"})
        q = parse_qs(urlsplit(str(req.url)).query)
        if p == "/user": return httpx.Response(200, json={"id": 1, "username": self.user, "email": "private@example.com"})
        if p == "/namespaces":
            rows = [{"id": 1, "kind": "user", "full_path": self.user}] + [{"id": 10 + i, "kind": "group", "full_path": g}
                                                                         for i, g in enumerate(self.groups)]
            return httpx.Response(200, json=rows)
        if p == "/projects" and m == "GET":
            rows = [x for x in self.projects if not q.get("search") or q["search"][0].lower() in x["path_with_namespace"].lower()]
            page, size = int(q["page"][0]), int(q["per_page"][0])
            self.last_query = {k: v[0] for k, v in q.items()}
            more = page * size < len(rows)
            return httpx.Response(200, json=rows[(page - 1) * size: page * size], headers={"x-next-page": str(page + 1) if more else ""})
        if p == "/projects" and m == "POST":
            path = f"{self.user if 'namespace_id' not in body else self.groups[body['namespace_id'] - 10]}/{body['path']}"
            if path.lower() in self.exists:
                return httpx.Response(400, json={"message": {"name": ["has already been taken"], "path": ["has already been taken"]}})
            self.created.append((path, body))
            return httpx.Response(201, json={"id": 4242, "path_with_namespace": path, "default_branch": "main",
                                             "web_url": f"https://gitlab.com/{path}", "visibility": body["visibility"]})
        mm = re.fullmatch(r"/projects/(\d+)/repository/branches/main", p)
        if mm: return httpx.Response(200, json={"name": "main", "commit": {"id": "a" * 40}})
        if re.fullmatch(r"/projects/\d+/repository/commits", p) and m == "POST":
            self.commits.append(body); return httpx.Response(201, json={"id": "d" * 40})
        mm = re.fullmatch(r"/projects/(.+)", p)
        if mm and m == "GET":
            r = next((x for x in self.projects if x["path_with_namespace"].lower() == mm.group(1).lower()), None)
            return httpx.Response(200, json=r) if r else httpx.Response(404, json={"message": "404 Project Not Found"})
        return httpx.Response(404, json={})


def probe_net(private_names=()):
    """Anonymous visibility probe for gitlab.com: a project is private (404) when listed, else public."""
    priv = {n.lower() for n in private_names}

    def http(req):
        name = unquote(req.url.raw_path.decode().split("/api/v4/projects/", 1)[1]).lower()
        return httpx.Response(404, json={}) if name in priv else httpx.Response(200, json={"visibility": "public"})
    return ScmNet(resolver=lambda h: ["172.65.251.78"], http=httpx.Client(transport=httpx.MockTransport(http)),
                  run=lambda *a, **k: None)


@pytest.fixture()
def lw(w):
    store = MemorySecretStore()
    store.put("gitlab_oauth_client_id", CLIENT_ID)
    store.put("gitlab_oauth_client_secret", CLIENT_SECRET)
    w.svc.secrets = w.svc.secret_store = store
    w.gl = FakeGitLab()
    w.svc.gitlab_http = w.gl.client
    w.svc.scm_net = probe_net()
    w.svc.registry, w.svc.vulns = FakeRegistry(), vulns_for("python")
    return w


def link(p, mode="popup", follow=False):
    r = p.c.get(f"/auth/gitlab/start?mode={mode}", follow_redirects=False)
    assert r.status_code == 302, r.text
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    return p.c.get(f"/auth/gitlab/callback?code=abc123&state={state}", follow_redirects=follow)


def stored(w, tenant, aid):
    return json.loads(w.svc.secret_store.get(L.link_secret_name(tenant, aid)))


def expire(w, tenant, aid, **over):
    d = {**stored(w, tenant, aid), "exp": time.time() - 5, **over}
    w.svc.secret_store.put(L.link_secret_name(tenant, aid), json.dumps(d))


# ---------------------------------------------------------------- configuration (missing config path)
def test_unconfigured_is_a_plain_note_not_an_error(w):
    a = person(w)
    w.svc.secrets = w.svc.secret_store = MemorySecretStore()
    assert a.c.get("/v1/scm/gitlab/status").json() == {"configured": False, "linked": False, "expired": False, "login": None,
                                                       "redirect_uri": "https://wb.test/auth/gitlab/callback"}
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    assert r.status_code == 200 and "GitLab sign-in is not configured yet" in r.text and "gitlab.com/oauth" not in r.text
    assert '"reason":"not_configured"' in r.text and '"type":"arachne-gitlab"' in r.text
    assert "__Host-gl-link" not in r.headers.get("set-cookie", "")
    for placeholder in ("not-configured", ""):
        w.svc.secrets.put("gitlab_oauth_client_id", placeholder or " ")
        w.svc.secrets.put("gitlab_oauth_client_secret", "not-configured")
        assert a.c.get("/v1/scm/gitlab/status").json()["configured"] is False
    assert a.c.post("/v1/scaffold/publish", json={**BODY, "provider": "gitlab", "repo_name": "x"}).json()["error"] == "gitlab_not_linked"


def test_start_requires_a_signed_in_person(lw):
    anon = TestClient(lw.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/auth/gitlab/start", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/auth/login"
    assert anon.get("/v1/scm/gitlab/repos").status_code == 401
    assert anon.get("/v1/scm/gitlab/status").status_code == 401


# ---------------------------------------------------------------- the flow
def test_start_redirects_to_gitlab_with_pkce_state_scope_and_a_sealed_cookie(lw):
    a = person(lw)
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    u = urlsplit(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert f"{u.scheme}://{u.netloc}{u.path}" == "https://gitlab.com/oauth/authorize"
    assert q["client_id"] == CLIENT_ID and q["scope"] == "api read_user" and q["response_type"] == "code"
    assert q["code_challenge_method"] == "S256" and len(q["state"]) >= 32 and len(q["code_challenge"]) >= 40
    assert q["redirect_uri"] == "https://wb.test/auth/gitlab/callback" and CLIENT_SECRET not in r.headers["location"]
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-gl-link=") and "HttpOnly" in sc and "SameSite=lax" in sc and "Secure" in sc and q["state"] not in sc


def test_callback_stores_the_pair_write_only_and_the_popup_page_names_the_exact_origin(lw, caplog):
    a = person(lw)
    caplog.set_level(logging.DEBUG)
    r = link(a)
    assert r.status_code == 200 and 'window.opener.postMessage({"type":"arachne-gitlab","ok":true},"https://wb.test")' in r.text
    assert "GitLab connected" in r.text and "'*'" not in r.text
    d = stored(lw, a.tenant, a.aid)
    assert d["token"] == TOKEN and d["refresh"] == REFRESH and d["login"] == "gluser" and d["expired"] is False
    assert d["exp"] > time.time() + 7000
    assert L.link_secret_name(a.tenant, a.aid).startswith(f"remediation/tenants/{a.tenant}/scm/gitlab-oauth-")
    exch = next(c for c in lw.gl.calls if c[1].endswith("/oauth/token"))
    assert exch[3]["grant_type"] == "authorization_code" and exch[3]["code_verifier"] and exch[3]["client_secret"] == CLIENT_SECRET
    for blob in (r.text, str(r.headers), caplog.text, a.c.get("/v1/scm/gitlab/status").text):
        assert TOKEN not in blob and REFRESH not in blob and CLIENT_SECRET not in blob
    st = a.c.get("/v1/scm/gitlab/status").json()
    assert st["linked"] is True and st["expired"] is False and st["login"] == "gluser"


def test_redirect_mode_returns_to_the_connect_page(lw):
    r = link(person(lw), mode="redirect")
    assert r.status_code == 303 and r.headers["location"] == "/app?gitlab=ok#connect"


def test_state_mismatch_is_refused_and_stores_nothing(lw):
    a = person(lw)
    a.c.get("/auth/gitlab/start", follow_redirects=False)
    r = a.c.get("/auth/gitlab/callback?code=abc&state=not-the-state")
    assert r.status_code == 400 and "Your GitLab link expired" in r.text and '"ok":false' in r.text
    with pytest.raises(Exception): lw.svc.secret_store.get(L.link_secret_name(a.tenant, a.aid))
    assert not any(c[1].endswith("/oauth/token") for c in lw.gl.calls)
    assert a.c.get("/auth/gitlab/callback?code=abc").status_code == 400


def test_a_missing_cookie_or_another_browsers_state_is_refused(lw):
    a, b = person(lw), person(lw)
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    bare = TestClient(lw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    assert bare.get(f"/auth/gitlab/callback?code=x&state={state}").status_code == 400
    forged = TestClient(lw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    forged.cookies.set("__Host-gl-link", a.c.cookies.get("__Host-gl-link"), path="/")
    assert forged.get(f"/auth/gitlab/callback?code=x&state={state}").status_code == 400
    with pytest.raises(Exception): lw.svc.secret_store.get(L.link_secret_name(b.tenant, b.aid))


def test_a_github_state_cookie_is_not_a_gitlab_one(lw):
    a = person(lw)
    lw.svc.secrets.put("github_oauth_client_id", "Iv1.testclientid")
    lw.svc.secrets.put("github_oauth_client_secret", "gh-client-secret-0123456789")
    r = a.c.get("/auth/github/start", follow_redirects=False)
    gh_state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    gh_cookie = a.c.cookies.get("__Host-gh-link")
    assert gh_cookie
    a.c.cookies.set("__Host-gl-link", gh_cookie, path="/")                  # a real, valid GitHub state cookie under GitLab's name
    n = len(lw.gl.calls)
    assert a.c.get(f"/auth/gitlab/callback?code=x&state={gh_state}").status_code == 400
    assert len(lw.gl.calls) == n
    with pytest.raises(Exception): lw.svc.secret_store.get(L.link_secret_name(a.tenant, a.aid))


def test_replaying_a_used_state_is_refused(lw):
    a = person(lw)
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    cookie = a.c.cookies.get("__Host-gl-link")
    assert a.c.get(f"/auth/gitlab/callback?code=abc&state={state}").status_code == 200
    n = len(lw.gl.calls)
    a.c.cookies.set("__Host-gl-link", cookie, path="/")
    assert a.c.get(f"/auth/gitlab/callback?code=abc&state={state}").status_code == 400
    assert not any(c[1].endswith("/oauth/token") for c in lw.gl.calls[n:])


def test_denied_and_failed_exchange_are_branded_failures(lw):
    a = person(lw)
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    d = a.c.get(f"/auth/gitlab/callback?error=access_denied&state={state}")
    assert d.status_code == 400 and "cancelled" in d.text and '"reason":"denied"' in d.text and "Back to Arachne" in d.text
    lw.gl.exchange_fail = True
    out = link(a)
    assert out.status_code == 400 and "did not complete" in out.text and "invalid_grant" not in out.text
    assert a.c.get("/v1/scm/gitlab/status").json()["linked"] is False


# ---------------------------------------------------------------- projects
def test_repos_require_a_link_and_return_only_safe_fields(lw):
    a = person(lw)
    r = a.c.get("/v1/scm/gitlab/repos")
    assert r.status_code == 409 and r.json()["error"] == "gitlab_not_linked"
    link(a)
    j = a.c.get("/v1/scm/gitlab/repos").json()
    assert len(j["repos"]) == 30 and j["has_more"] is True and j["page"] == 1
    first = j["repos"][0]
    assert set(first) == {"id", "full_name", "name", "owner", "visibility", "default_branch", "pushed_at", "archived", "fork", "connected"}
    assert first["owner"] == "gluser" and first["visibility"] == "private" and first["connected"] is False
    assert "LEAK" not in json.dumps(j) and TOKEN not in json.dumps(j)
    q = lw.gl.last_query
    assert q["membership"] == "true" and q["order_by"] == "last_activity_at" and q["per_page"] == "30"


def test_repo_paging_and_search(lw):
    a = person(lw)
    link(a)
    p2 = a.c.get("/v1/scm/gitlab/repos?page=2").json()
    assert [x["full_name"] for x in p2["repos"]] == [f"gluser/app-{i:02d}" for i in range(30, 45)] and p2["has_more"] is False
    s = a.c.get("/v1/scm/gitlab/repos?q=APP-4").json()
    assert [x["full_name"] for x in s["repos"]] == [f"gluser/app-4{i}" for i in range(5)] and s["has_more"] is False
    assert lw.gl.last_query["search"] == "APP-4"
    s1 = a.c.get("/v1/scm/gitlab/repos?q=app&per_page=10&page=2").json()
    assert len(s1["repos"]) == 10 and s1["has_more"] is True and s1["repos"][0]["full_name"] == "gluser/app-10"
    assert a.c.get("/v1/scm/gitlab/repos?q=zzz").json()["repos"] == []
    sent = [c for c in lw.gl.calls if "/api/v4/projects?" in c[1]]
    assert all(c[2]["authorization"] == f"Bearer {TOKEN}" for c in sent)


def test_a_group_project_with_subgroups_is_listed_with_its_full_path(lw):
    lw.gl.projects = [make_project("acme/platform/api", pid=5)]
    a = person(lw)
    link(a)
    x = a.c.get("/v1/scm/gitlab/repos").json()["repos"][0]
    assert x["full_name"] == "acme/platform/api" and x["owner"] == "acme/platform"


# ---------------------------------------------------------------- one-click connect
def test_connect_creates_normal_connections_public_without_a_token_private_with_one(lw):
    a = person(lw)
    link(a)
    lw.svc.scm_net = probe_net(private_names=["gluser/app-00", "gluser/app-05"])
    r = a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-01", "gluser/app-05", "gluser/app-01", "nobody/none"]})
    assert r.status_code == 200, r.text
    res = {x["full_name"]: x for x in r.json()["results"]}
    assert r.json()["connected"] == 2 and set(res) == {"gluser/app-01", "gluser/app-05", "nobody/none"}
    pub, priv = res["gluser/app-01"]["connection"], res["gluser/app-05"]["connection"]
    assert pub["provider"] == "gitlab" and pub["visibility"] == "public" and pub["token"] is False and pub["fix_jobs"] is True
    assert priv["visibility"] == "private" and priv["token"] is True and priv["fix_jobs"] is False and priv["pr"] == "enabled"
    assert res["nobody/none"]["ok"] is False and res["nobody/none"]["error"] == "not_found"
    assert lw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN        # its own copy of the token
    assert TOKEN not in r.text and REFRESH not in r.text
    assert {c["repo"] for c in a.c.get("/v1/scm/connections").json()} == {"gitlab.com/gluser/app-01", "gitlab.com/gluser/app-05"}
    repos = {x["full_name"]: x for x in a.c.get("/v1/scm/gitlab/repos?q=app-0").json()["repos"]}
    assert repos["gluser/app-01"]["connected"] is True and repos["gluser/app-02"]["connected"] is False


def test_connect_validates_input(lw):
    a = person(lw)
    link(a)
    assert a.c.post("/v1/scm/gitlab/connect", json={"repos": []}).status_code == 422
    assert a.c.post("/v1/scm/gitlab/connect", json={"repos": "g/p"}).status_code == 422
    assert a.c.post("/v1/scm/gitlab/connect", json={"repos": [f"o/r{i}" for i in range(21)]}).status_code == 422
    bad = a.c.post("/v1/scm/gitlab/connect", json={"repos": ["../../etc/passwd", 5, "https://evil/x/y", "a/..", "../b", "x"]}).json()["results"]
    assert [x["ok"] for x in bad] == [False] * 6 and all(x["error"] == "invalid_repo" for x in bad)
    assert a.c.get("/v1/scm/connections").json() == []


def test_post_and_delete_need_the_csrf_token(lw):
    a = person(lw)
    link(a)
    bare = TestClient(lw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(a.c.cookies))
    assert bare.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-01"]}).status_code == 403
    assert bare.delete("/v1/scm/gitlab").status_code == 403
    assert bare.post("/v1/scaffold/publish", json={"provider": "gitlab"}).status_code == 403
    assert a.c.get("/v1/scm/gitlab/status").json()["linked"] is True


def test_a_viewer_cannot_connect_but_can_remove_their_own_sign_in(lw):
    owner = person(lw)
    org, viewer, h = _org_member(lw, owner, "viewer")
    assert viewer.post("/v1/scm/gitlab/connect", json={"repos": ["o/r"]}).status_code == 403
    assert viewer.delete("/v1/scm/gitlab").status_code == 200
    assert viewer.post("/v1/scaffold/publish", json={"provider": "gitlab", "repo_name": "x"}).status_code == 403


# ---------------------------------------------------------------- the 2-hour token: refresh and refresh failure
def test_an_expiring_token_is_refreshed_before_the_call_and_the_new_pair_is_written_back(lw):
    a = person(lw)
    link(a)
    lw.svc.scm_net = probe_net(private_names=["gluser/app-05"])
    priv = next(x for x in a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-05"]}).json()["results"])["connection"]
    expire(lw, a.tenant, a.aid)
    n = len(lw.gl.calls)
    r = a.c.get("/v1/scm/gitlab/repos")
    assert r.status_code == 200 and len(r.json()["repos"]) == 30
    calls = lw.gl.calls[n:]
    assert calls[0][1].endswith("/oauth/token") and calls[0][3]["grant_type"] == "refresh_token" and calls[0][3]["refresh_token"] == REFRESH
    assert calls[0][3]["client_secret"] == CLIENT_SECRET
    assert calls[1][2]["authorization"] == f"Bearer {lw.gl.token}" and lw.gl.token != TOKEN        # the call used the new token
    d = stored(lw, a.tenant, a.aid)
    assert d["token"] == lw.gl.token and d["refresh"] == lw.gl.refresh and d["exp"] > time.time() + 7000 and d["login"] == "gluser"
    assert lw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == lw.gl.token           # the connection's copy follows
    assert a.c.get("/v1/scm/gitlab/repos").status_code == 200
    assert sum(1 for c in lw.gl.calls if c[1].endswith("/oauth/token")) == 2                       # exchange + one refresh only
    assert REFRESH not in r.text and lw.gl.token not in r.text


def test_a_401_from_gitlab_triggers_one_refresh_and_a_retry(lw):
    a = person(lw)
    link(a)
    lw.gl.token = "glpat-revokedthenreissued00000000"        # server no longer accepts the stored token ...
    lw.gl.refresh = REFRESH                                  # ... but the refresh token still works
    r = a.c.get("/v1/scm/gitlab/repos")
    assert r.status_code == 200 and stored(lw, a.tenant, a.aid)["token"] == lw.gl.token


def test_a_failed_refresh_marks_the_link_expired_and_asks_to_reconnect(lw):
    a = person(lw)
    link(a)
    expire(lw, a.tenant, a.aid)
    lw.gl.refresh_fail = True
    r = a.c.get("/v1/scm/gitlab/repos")
    assert r.status_code == 409 and r.json()["error"] == "gitlab_reauth" and "Continue with GitLab" in r.json()["detail"]
    assert "LEAKY" not in r.text and REFRESH not in r.text
    st = a.c.get("/v1/scm/gitlab/status").json()
    assert st == {"configured": True, "linked": False, "expired": True, "login": "gluser",
                  "redirect_uri": "https://wb.test/auth/gitlab/callback"}
    assert stored(lw, a.tenant, a.aid)["refresh"] == ""
    n = len(lw.gl.calls)
    for path in ("/v1/scm/gitlab/repos", "/v1/scm/gitlab/owners"):
        assert a.c.get(path).json()["error"] == "gitlab_reauth"
    assert a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-01"]}).json()["error"] == "gitlab_reauth"
    assert a.c.post("/v1/scaffold/publish", json={**BODY, "provider": "gitlab", "repo_name": "x"}).json()["error"] == "gitlab_reauth"
    assert len(lw.gl.calls) == n                                                     # nothing more is sent to GitLab
    lw.gl.refresh_fail = False
    assert link(a).status_code == 200 and a.c.get("/v1/scm/gitlab/status").json()["linked"] is True    # reconnecting heals it
    assert a.c.delete("/v1/scm/gitlab").status_code == 200


def test_a_transient_refresh_error_does_not_expire_the_link(lw):
    a = person(lw)
    link(a)
    expire(lw, a.tenant, a.aid)
    lw.gl.refresh_status = 503
    r = a.c.get("/v1/scm/gitlab/repos")
    assert r.status_code == 502 and r.json()["error"] == "gitlab_unreachable"
    assert a.c.get("/v1/scm/gitlab/status").json()["linked"] is True
    lw.gl.refresh_status = 400
    assert a.c.get("/v1/scm/gitlab/repos").status_code == 200


def test_reconnecting_after_expiry_heals_a_private_connections_token_copy(lw):
    a = person(lw)
    link(a)
    lw.svc.scm_net = probe_net(private_names=["gluser/app-05"])
    priv = a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-05"]}).json()["results"][0]["connection"]
    expire(lw, a.tenant, a.aid)
    lw.gl.refresh_fail = True
    assert a.c.get("/v1/scm/gitlab/repos").json()["error"] == "gitlab_reauth"
    assert lw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN                 # dead copy
    lw.gl.refresh_fail = False
    lw.gl.token = "glpat-reconnected00000000000000"
    lw.gl.issue = lambda rotate=True: {"access_token": lw.gl.token, "refresh_token": "glrt-reconnected0000000000", "expires_in": 7200}
    assert link(a).status_code == 200
    assert lw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == "glpat-reconnected00000000000000"
    assert a.c.delete("/v1/scm/gitlab").json()["connections_cleared"] == 1


def test_a_token_without_a_refresh_token_expires_cleanly(lw):
    a = person(lw)
    link(a)
    expire(lw, a.tenant, a.aid, refresh="")
    assert a.c.get("/v1/scm/gitlab/repos").json()["error"] == "gitlab_reauth"
    assert a.c.get("/v1/scm/gitlab/status").json()["expired"] is True


def test_a_refused_refresh_does_not_clobber_a_pair_another_instance_already_rotated():
    stored_now = {"token": "glpat-newer0000000000000000", "refresh": "glrt-newer00000000000000", "exp": time.time() + 7000,
                  "login": "gluser", "expired": False}
    saved = []
    mine = {"token": TOKEN, "refresh": REFRESH, "exp": time.time() - 5, "login": "gluser", "expired": False}
    fake = FakeGitLab(); fake.refresh_fail = True; fake.token = stored_now["token"]
    gl = L.GitLabUser(mine, fake.client, cfg=L.OAuthConfig(CLIENT_ID, CLIENT_SECRET), redirect_uri="https://wb.test/auth/gitlab/callback",
                      save=saved.append, reload=lambda: stored_now)
    # reload() returns the newer pair on the first look (inside the lock) -> adopted without calling GitLab at all
    assert gl.user()["username"] == "gluser" and gl.token == stored_now["token"] and saved == []
    # a stale reload at first, newer only after GitLab refuses: still adopted, never marked expired
    seq = iter([None, stored_now, stored_now])
    gl2 = L.GitLabUser(dict(mine), fake.client, cfg=L.OAuthConfig(CLIENT_ID, CLIENT_SECRET), redirect_uri="x",
                       save=saved.append, reload=lambda: next(seq))
    gl2._refresh()
    assert gl2.token == stored_now["token"] and saved == []


# ---------------------------------------------------------------- isolation
def test_person_b_never_sees_person_a_token_or_projects(lw):
    a, b = person(lw), person(lw)
    link(a)
    sb = b.c.get("/v1/scm/gitlab/status").json()
    assert sb["linked"] is False and sb["login"] is None
    for path in ("/v1/scm/gitlab/repos", "/v1/scm/gitlab/owners"):
        r = b.c.get(path)
        assert r.status_code == 409 and r.json()["error"] == "gitlab_not_linked"
    assert b.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-01"]}).json()["error"] == "gitlab_not_linked"
    assert b.c.post("/v1/scaffold/publish", json={**BODY, "provider": "gitlab", "repo_name": "x"}).json()["error"] == "gitlab_not_linked"
    r = b.c.get("/v1/scm/gitlab/repos", headers={"x-tenant-id": a.tenant})
    assert r.status_code == 403 and TOKEN not in r.text
    assert L.link_secret_name(a.tenant, a.aid) != L.link_secret_name(b.tenant, b.aid)
    assert L.link_secret_name(a.tenant, a.aid) != L.link_secret_name(a.tenant, b.aid)
    from remediation import github_link as G
    assert L.link_secret_name(a.tenant, a.aid) != G.link_secret_name(a.tenant, a.aid)         # not GitHub's secret
    assert b.c.delete("/v1/scm/gitlab").status_code == 200
    assert a.c.get("/v1/scm/gitlab/status").json()["linked"] is True


def test_the_same_person_has_a_separate_link_per_organisation(lw):
    a = person(lw)
    link(a)
    org = lw.acc.create_org(a.aid, "org-" + "abc123")
    r = a.c.get("/v1/scm/gitlab/status", headers={"x-tenant-id": org})
    assert r.status_code == 200 and r.json()["linked"] is False


# ---------------------------------------------------------------- disconnect
def test_unlink_revokes_at_gitlab_and_deletes_the_secret(lw):
    a = person(lw)
    link(a)
    out = a.c.delete("/v1/scm/gitlab")
    assert out.status_code == 200 and out.json() == {"revoked": True, "connections_cleared": 0}
    with pytest.raises(Exception): lw.svc.secret_store.get(L.link_secret_name(a.tenant, a.aid))
    rev = [c for c in lw.gl.calls if c[1] == "https://gitlab.com/oauth/revoke"]
    assert [c[3]["token"] for c in rev] == [TOKEN, REFRESH]
    assert all(c[3]["client_id"] == CLIENT_ID and c[3]["client_secret"] == CLIENT_SECRET for c in rev)
    assert a.c.get("/v1/scm/gitlab/status").json()["linked"] is False
    assert a.c.delete("/v1/scm/gitlab").json() == {"revoked": False, "connections_cleared": 0}


def test_unlink_also_clears_connection_secrets_holding_a_copy_of_the_token(lw):
    a = person(lw)
    link(a)
    lw.svc.scm_net = probe_net(private_names=["gluser/app-05"])
    conn = a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-05", "gluser/app-01"]}).json()["results"]
    priv = next(x for x in conn if x["full_name"] == "gluser/app-05")["connection"]
    own = a.c.post("/v1/scm/connections", json={"provider": "gitlab", "repo": "someone/else", "token": "glpat-ownpersonaltoken0123456789"}).json()
    out = a.c.delete("/v1/scm/gitlab").json()
    assert out["connections_cleared"] == 1
    with pytest.raises(Exception): lw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"]))
    assert lw.svc.secret_store.get(scm_secret_name(a.tenant, own["id"])) == "glpat-ownpersonaltoken0123456789"
    listed = {c["repo"]: c for c in a.c.get("/v1/scm/connections").json()}
    assert listed["gitlab.com/gluser/app-05"]["token"] is False and listed["gitlab.com/someone/else"]["token"] is True


# ---------------------------------------------------------------- create a project and push
PUB = {**BODY, "provider": "gitlab", "repo_name": "my-demo", "private": True}


def test_publish_creates_the_project_and_pushes_everything_in_one_commit(lw):
    a = person(lw)
    link(a)
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 201, r.text
    j = r.json()
    assert j["repo"]["full_name"] == "gluser/my-demo" and j["repo"]["visibility"] == "private" and j["files"] == 3
    assert j["repo"]["html_url"] == "https://gitlab.com/gluser/my-demo" and "vulnerability_check" in j
    full, body = lw.gl.created[0]
    assert full == "gluser/my-demo" and body["visibility"] == "private" and body["initialize_with_readme"] is True and "namespace_id" not in body
    assert len(lw.gl.commits) == 1                                            # one commit
    c = lw.gl.commits[0]
    acts = {x["file_path"]: x["action"] for x in c["actions"]}
    assert acts == {".gitignore": "create", "README.md": "update", "requirements.txt": "create"}     # GitLab made README.md already
    assert c["branch"] == "main" and "force" not in c and "start_branch" not in c
    assert not any(x[0] in ("DELETE", "PUT", "PATCH") for x in lw.gl.calls if "/api/v4/" in x[1])
    assert TOKEN not in r.text
    lw.gl.projects.append(make_project("gluser/my-demo", private=True))                     # then "Connect it" through the normal path
    lw.svc.scm_net = probe_net(private_names=["gluser/my-demo"])
    assert a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/my-demo"]}).json()["connected"] == 1


def test_publish_fails_clearly_when_the_name_exists_and_changes_nothing(lw):
    a = person(lw)
    link(a)
    lw.gl.exists = {"gluser/my-demo"}
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 409 and r.json()["error"] == "name_exists" and r.json()["field"] == "repo_name"
    assert "already exists" in r.json()["detail"] and lw.gl.commits == [] and lw.gl.created == []


def test_publish_to_a_group_the_person_belongs_to(lw):
    a = person(lw)
    link(a)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": "ACME", "private": False})
    assert r.status_code == 201 and r.json()["repo"]["full_name"] == "acme/my-demo" and r.json()["repo"]["visibility"] == "public"
    assert lw.gl.created[0][1]["namespace_id"] == 10 and lw.gl.created[0][1]["visibility"] == "public"
    assert a.c.get("/v1/scm/gitlab/owners").json()["owners"] == [{"login": "gluser", "kind": "user"}, {"login": "acme", "kind": "org"}]


@pytest.mark.parametrize("owner", ["evil-group", "someone-else", "acme/../x", "a" * 120, "gluser/../../x", "acme/sub"])
def test_publish_refuses_owners_the_person_cannot_create_in(lw, owner):
    a = person(lw)
    link(a)
    before = len(lw.gl.calls)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": owner})
    assert r.status_code == 403 and r.json()["error"] == "owner_not_allowed"
    assert lw.gl.created == [] and not any(c[0] != "GET" for c in lw.gl.calls[before:])


@pytest.mark.parametrize("name", ["", "has space", "-lead", "../x", "x/y", "a" * 101, "ends.git", "dots..x", "x\n", ".hidden", None, 5])
def test_publish_validates_the_name_strictly(lw, name):
    a = person(lw)
    link(a)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "repo_name": name})
    assert r.status_code == 422 and r.json()["error"] == "invalid_repo_name" and lw.gl.created == []


def test_publish_provider_dispatch_and_validation(lw):
    a = person(lw)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "provider": "bitbucket"})
    assert r.status_code == 422 and r.json()["error"] == "invalid_provider" and r.json()["field"] == "provider"
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "provider": ["gitlab"]}).json()["error"] == "invalid_provider"
    assert a.c.post("/v1/scaffold/publish", json={k: v for k, v in PUB.items() if k != "provider"}).json()["error"] == "github_not_linked"
    link(a)
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "language": "cobol"}).json()["error"] == "language_not_supported"
    assert lw.gl.created == []


def test_publish_validates_the_private_flag(lw):
    a = person(lw)
    link(a)
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "private": "yes"}).json()["error"] == "invalid_private"


def test_publish_is_rate_limited(lw):
    a = person(lw)
    link(a)
    lw.gl.exists = {"gluser/my-demo"}
    codes = [a.c.post("/v1/scaffold/publish", json=PUB).status_code for _ in range(7)]
    assert codes[:5] == [409] * 5 and codes[5:] == [429, 429]


def test_a_half_finished_publish_names_the_project(lw):
    a = person(lw)
    link(a)
    orig = lw.gl.handle
    lw.svc.gitlab_http = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(500, json={}) if req.url.path.endswith("/repository/commits") else orig(req)))
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 502 and r.json()["error"] == "publish_incomplete" and r.json()["repo"]["full_name"] == "gluser/my-demo"
    assert "was created but the files could not be pushed" in r.json()["detail"]


# ---------------------------------------------------------------- the user's client is its own, narrow thing
def test_the_user_client_allowlist_force_ban_and_single_project_writes():
    gl = L.GitLabUser({"token": TOKEN, "exp": time.time() + 3000}, FakeGitLab().client)
    for m, p in [("DELETE", "/projects/1"), ("PUT", "/projects/1"), ("GET", "/projects/1/members"), ("GET", "/graphql"),
                 ("POST", "/projects/1/repository/branches"), ("POST", "/user/keys"), ("GET", "/projects/a/../x"),
                 ("POST", "/projects/1/hooks"), ("PUT", "/projects/1/repository/commits"), ("POST", "/projects/x%2Fy/repository/commits")]:
        with pytest.raises(PermissionError): gl.request(m, p)
    with pytest.raises(PermissionError): gl.request("POST", "/projects/9/repository/commits", json_body={"actions": []})     # none created yet
    gl.write_project = "9"
    ok = {"branch": "main", "commit_message": "m", "actions": [{"action": "create", "file_path": "a", "content": "b"}]}
    gl.request("POST", "/projects/9/repository/commits", json_body=ok)
    with pytest.raises(PermissionError): gl.request("POST", "/projects/10/repository/commits", json_body=ok)             # another project
    with pytest.raises(PermissionError): gl.request("POST", "/projects/9/repository/commits", json_body={**ok, "force": True})
    with pytest.raises(PermissionError): gl.request("POST", "/projects/9/repository/commits", json_body={**ok, "start_branch": "x"})
    with pytest.raises(PermissionError):
        gl.request("POST", "/projects/9/repository/commits", json_body={**ok, "actions": [{"action": "delete", "file_path": "a"}]})
    with pytest.raises(PermissionError): gl.request("POST", "/projects", json_body={"name": "x", "path": "x", "force": True})
    with pytest.raises(PermissionError): gl.request("POST", "/projects", json_body={"name": "x", "path": "x", "import_url": "http://x"})
    assert TOKEN not in repr(gl)


def test_arachnes_own_guard_and_the_github_user_client_are_untouched():
    from remediation.scm.guard import GitHubGuard, GuardViolation
    g = GitHubGuard("aadhi0612/vulnerabilities", dry_run=False)
    for m, p, b in [("POST", "/user/repos", {}), ("POST", "/orgs/x/repos", {}), ("GET", "/user", None), ("GET", "/user/repos", None)]:
        with pytest.raises(GuardViolation): g.authorize(m, p, b)


# ---------------------------------------------------------------- the page
def test_connect_page_gitlab_flow_contract():
    from remediation.api import web_assets
    html = (web_assets.WEB / "app" / "index.html").read_text()
    for needle in ("Continue with GitLab", "arachne-gitlab", "/auth/gitlab/start?mode=", "/v1/scm/gitlab/", "Enter a URL instead",
                   "GitLab sign-in is not configured yet", "Disconnect GitLab", "Create GitLab project", "Create it on",
                   "expired", "Self-hosted GitLab needs its own OAuth application",
                   "Scanning and fixing private repositories is not supported yet",
                   "scanning and automatic fix jobs support public repositories only for now"):
        assert needle in html, needle
    assert "innerHTML" not in html and "alert(" not in html and "postMessage('*'" not in html
    assert "Continue with GitHub" in html and "window.open('/auth/github/start?mode=popup'" in html     # GitHub's flow stays


# ---------------------------------------------------------------- nothing secret leaves
def test_no_audit_record_or_log_carries_a_token(lw, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    seen = []
    real = lw.svc.storage.audit
    monkeypatch.setattr(lw.svc.storage, "audit", lambda *a, **k: (seen.append((a, k)), real(*a, **k))[1])
    a = person(lw)
    link(a)
    lw.svc.scm_net = probe_net(private_names=["gluser/app-05"])
    a.c.post("/v1/scm/gitlab/connect", json={"repos": ["gluser/app-05", "gluser/app-01"]})
    expire(lw, a.tenant, a.aid)
    a.c.get("/v1/scm/gitlab/repos")                                  # refresh
    a.c.post("/v1/scaffold/publish", json=PUB)
    a.c.delete("/v1/scm/gitlab")
    actions = [x[0][2] for x in seen]
    assert {"scm.gitlab_link", "scm.connect", "scm.token_set", "scaffold.publish", "scm.gitlab_unlink"} <= set(actions)
    blob = json.dumps(seen, default=str) + caplog.text
    for secret in (TOKEN, REFRESH, CLIENT_SECRET, lw.gl.token, lw.gl.refresh):
        assert secret not in blob
