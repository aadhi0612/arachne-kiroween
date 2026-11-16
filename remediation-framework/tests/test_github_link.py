# ruff: noqa: F811  (pytest fixtures imported from sibling test modules)
"""'Continue with GitHub': the OAuth web flow (state, PKCE, single use, session binding), write-only token storage,
the repository list (paging, search), one-click connect, cross-tenant isolation, and creating a repository from a
scaffold. GitHub is a fake httpx transport; secrets are in memory. No network."""
import json
import logging
import re
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from remediation import github_link as G
from remediation.scm.probe import ScmNet
from remediation.secrets import MemorySecretStore, scm_secret_name
from test_metering_flow import w, person  # noqa: F401  (fixture + helpers)
from test_scaffold import BODY, FakeRegistry, vulns_for
from test_scm_connections import _org_member

TOKEN = "gho_SUPERSECRETTOKEN0123456789abcdef"
CLIENT_ID, CLIENT_SECRET = "Iv1.testclientid", "client-secret-value-0123456789"


def make_repo(full, private=False, lang="Python", pushed="2026-11-01T10:00:00Z"):
    o, n = full.split("/")
    return {"full_name": full, "name": n, "owner": {"login": o, "id": 9, "site_admin": False}, "private": private,
            "language": lang, "default_branch": "main", "pushed_at": pushed, "archived": False, "fork": False,
            "clone_url": "https://github.com/x.git", "permissions": {"admin": True}, "node_id": "LEAK", "html_url": "u"}


class FakeGitHub:
    """api.github.com + the OAuth token endpoint, as an httpx MockTransport. Records every request."""
    def __init__(self, login="octo", repos=None, orgs=("acme",), token=TOKEN, exists=()):
        self.login, self.orgs, self.token, self.exists = login, list(orgs), token, {e.lower() for e in exists}
        self.repos = repos if repos is not None else [make_repo(f"{login}/app-{i:02d}", private=i % 5 == 0) for i in range(45)]
        self.calls, self.created, self.commit_calls, self.exchange_fail = [], [], [], False
        self.client = httpx.Client(transport=httpx.MockTransport(self.handle))

    def handle(self, req: httpx.Request) -> httpx.Response:
        p, m = req.url.path, req.method
        body = json.loads(req.content) if req.content and req.headers.get("content-type", "").startswith("application/json") else None
        self.calls.append((m, str(req.url), dict(req.headers), body or (req.content.decode() if req.content else None)))
        if p == "/login/oauth/access_token":
            if self.exchange_fail: return httpx.Response(200, json={"error": "bad_verification_code"})
            return httpx.Response(200, json={"access_token": self.token, "token_type": "bearer", "scope": "repo,read:user"})
        if m == "DELETE" and p.startswith("/applications/"): return httpx.Response(204)
        if req.headers.get("authorization") != f"Bearer {self.token}": return httpx.Response(401, json={"message": "Bad credentials"})
        if p == "/user": return httpx.Response(200, json={"login": self.login, "id": 1, "email": "private@example.com"})
        if p == "/user/orgs": return httpx.Response(200, json=[{"login": o} for o in self.orgs])
        if p == "/user/repos" and m == "GET":
            q = parse_qs(urlsplit(str(req.url)).query)
            page, size = int(q["page"][0]), int(q["per_page"][0])
            rows = self.repos[(page - 1) * size: page * size]
            more = page * size < len(self.repos)
            return httpx.Response(200, json=rows, headers={"link": '<https://api.github.com/x?page=2>; rel="next"'} if more else {})
        if (m, p) in (("POST", "/user/repos"),) or (m == "POST" and re.fullmatch(r"/orgs/[^/]+/repos", p)):
            owner = self.login if p == "/user/repos" else p.split("/")[2]
            full = f"{owner}/{body['name']}"
            if full.lower() in self.exists:
                return httpx.Response(422, json={"message": "Repository creation failed.",
                                                 "errors": [{"resource": "Repository", "code": "custom", "field": "name",
                                                             "message": "name already exists on this account"}]})
            self.created.append((full, body))
            return httpx.Response(201, json={"full_name": full, "default_branch": "main", "private": body["private"]})
        mm = re.fullmatch(r"/repos/([^/]+/[^/]+)", p)
        if mm and m == "GET":
            r = next((x for x in self.repos if x["full_name"].lower() == mm.group(1).lower()), None)
            return httpx.Response(200, json=r) if r else httpx.Response(404, json={"message": "Not Found"})
        if re.fullmatch(r"/repos/[^/]+/[^/]+/git/ref/heads/main", p):
            return httpx.Response(200, json={"object": {"sha": "a" * 40}})
        if re.fullmatch(r"/repos/[^/]+/[^/]+/git/commits/" + "a" * 40, p):
            return httpx.Response(200, json={"tree": {"sha": "b" * 40}})
        if re.fullmatch(r"/repos/[^/]+/[^/]+/git/trees", p):
            self.commit_calls.append(("tree", body)); return httpx.Response(201, json={"sha": "c" * 40})
        if re.fullmatch(r"/repos/[^/]+/[^/]+/git/commits", p):
            self.commit_calls.append(("commit", body)); return httpx.Response(201, json={"sha": "d" * 40})
        if m == "PATCH" and re.fullmatch(r"/repos/[^/]+/[^/]+/git/refs/heads/main", p):
            self.commit_calls.append(("ref", body)); return httpx.Response(200, json={"object": {"sha": "d" * 40}})
        return httpx.Response(404, json={"message": "Not Found"})


def probe_net(private_names=()):
    """Anonymous visibility probe: a repo is private (404) when listed, else public."""
    priv = {n.lower() for n in private_names}

    def http(req):
        name = "/".join(req.url.path.split("/")[2:4]).lower()
        return httpx.Response(404, json={}) if name in priv else httpx.Response(200, json={"private": False})
    return ScmNet(resolver=lambda h: ["140.82.112.3"], http=httpx.Client(transport=httpx.MockTransport(http)),
                  run=lambda *a, **k: None)


@pytest.fixture()
def gw(w):
    store = MemorySecretStore()
    store.put("github_oauth_client_id", CLIENT_ID)
    store.put("github_oauth_client_secret", CLIENT_SECRET)
    w.svc.secrets = w.svc.secret_store = store
    w.gh = FakeGitHub()
    w.svc.github_http = w.gh.client
    w.svc.scm_net = probe_net()
    w.svc.registry, w.svc.vulns = FakeRegistry(), vulns_for("python")
    return w


def link(p, w, follow=False, mode="popup"):
    """Run the whole flow for person p; returns the callback response."""
    r = p.c.get(f"/auth/github/start?mode={mode}", follow_redirects=False)
    assert r.status_code == 302, r.text
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    return p.c.get(f"/auth/github/callback?code=abc123&state={state}", follow_redirects=follow)


def secret_of(w, tenant, aid):
    return json.loads(w.svc.secret_store.get(G.link_secret_name(tenant, aid)))


# ---------------------------------------------------------------- configuration
def test_unconfigured_is_a_plain_note_not_an_error(w):
    a = person(w)
    w.svc.secrets = w.svc.secret_store = MemorySecretStore()
    assert a.c.get("/v1/scm/github/status").json() == {"configured": False, "linked": False, "login": None,
                                                       "redirect_uri": "https://wb.test/auth/github/callback"}
    r = a.c.get("/auth/github/start", follow_redirects=False)
    assert r.status_code == 200 and "GitHub sign-in is not configured yet" in r.text and "github.com/login" not in r.text
    assert '"reason":"not_configured"' in r.text
    assert "__Host-gh-link" not in r.headers.get("set-cookie", "")
    for placeholder in ("not-configured", ""):                       # what terraform seeds
        w.svc.secrets.put("github_oauth_client_id", placeholder or " ")
        w.svc.secrets.put("github_oauth_client_secret", "not-configured")
        assert a.c.get("/v1/scm/github/status").json()["configured"] is False


def test_start_requires_a_signed_in_person(gw):
    anon = TestClient(gw.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/auth/github/start", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/auth/login"
    assert anon.get("/v1/scm/github/repos").status_code == 401
    assert anon.get("/v1/scm/github/status").status_code == 401


# ---------------------------------------------------------------- the flow
def test_start_redirects_to_github_with_state_pkce_scope_and_a_sealed_cookie(gw):
    a = person(gw)
    r = a.c.get("/auth/github/start", follow_redirects=False)
    assert r.status_code == 302
    u = urlsplit(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert f"{u.scheme}://{u.netloc}{u.path}" == "https://github.com/login/oauth/authorize"
    assert q["client_id"] == CLIENT_ID and q["scope"] == "repo read:user" and q["code_challenge_method"] == "S256"
    assert q["redirect_uri"] == "https://wb.test/auth/github/callback" and len(q["state"]) >= 32 and len(q["code_challenge"]) >= 40
    assert CLIENT_SECRET not in r.headers["location"]
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-gh-link=") and "HttpOnly" in sc and "SameSite=lax" in sc and "Secure" in sc and "Path=/" in sc
    assert q["state"] not in sc                                       # sealed, not readable by the client


def test_callback_stores_the_token_write_only_and_the_popup_page_names_the_exact_origin(gw, caplog):
    a = person(gw)
    caplog.set_level(logging.DEBUG)
    r = link(a, gw)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert 'window.opener.postMessage({"type":"arachne-github","ok":true},"https://wb.test")' in r.text
    assert "window.close()" in r.text and "},300);" in r.text and "ok?" not in r.text       # a literal JS identifier would throw
    assert "'*'" not in r.text and '"*"' not in r.text
    assert secret_of(gw, a.tenant, a.aid) == {"token": TOKEN, "login": "octo"}
    assert G.link_secret_name(a.tenant, a.aid).startswith(f"remediation/tenants/{a.tenant}/scm/github-oauth-")
    exch = next(c for c in gw.gh.calls if c[1].endswith("/login/oauth/access_token"))
    assert "code_verifier=" in exch[3] and "client_secret=" in exch[3] and "code=abc123" in exch[3]
    for blob in (r.text, str(r.headers), caplog.text, *(str(x.headers) + x.text for x in [a.c.get("/v1/scm/github/status")])):
        assert TOKEN not in blob and CLIENT_SECRET not in blob
    st = a.c.get("/v1/scm/github/status").json()
    assert st["linked"] is True and st["login"] == "octo" and TOKEN not in json.dumps(st)


def test_redirect_mode_returns_to_the_connect_page(gw):
    a = person(gw)
    r = link(a, gw, mode="redirect")
    assert r.status_code == 303 and r.headers["location"] == "/app?github=ok#connect"


def test_state_mismatch_is_refused_and_stores_nothing(gw):
    a = person(gw)
    a.c.get("/auth/github/start", follow_redirects=False)
    r = a.c.get("/auth/github/callback?code=abc&state=not-the-state")
    assert r.status_code == 400 and "Your GitHub link expired" in r.text and '"ok":false' in r.text
    with pytest.raises(Exception): gw.svc.secret_store.get(G.link_secret_name(a.tenant, a.aid))
    assert not any(c[1].endswith("/login/oauth/access_token") for c in gw.gh.calls)
    assert a.c.get("/auth/github/callback?code=abc").status_code == 400            # no state at all


def test_a_missing_cookie_or_another_browsers_state_is_refused(gw):
    a, b = person(gw), person(gw)
    r = a.c.get("/auth/github/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    bare = TestClient(gw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    assert bare.get(f"/auth/github/callback?code=x&state={state}").status_code == 400     # B's session, no state cookie
    forged = TestClient(gw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    forged.cookies.set("__Host-gh-link", a.c.cookies.get("__Host-gh-link"), path="/")
    assert forged.get(f"/auth/github/callback?code=x&state={state}").status_code == 400   # A's cookie in B's session
    with pytest.raises(Exception): gw.svc.secret_store.get(G.link_secret_name(b.tenant, b.aid))


def test_replaying_a_used_state_is_refused(gw):
    a = person(gw)
    r = a.c.get("/auth/github/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    cookie = a.c.cookies.get("__Host-gh-link")
    assert a.c.get(f"/auth/github/callback?code=abc&state={state}").status_code == 200
    n = len(gw.gh.calls)
    a.c.cookies.set("__Host-gh-link", cookie, path="/")                       # the attacker still holds the cookie
    assert a.c.get(f"/auth/github/callback?code=abc&state={state}").status_code == 400
    assert not any(c[1].endswith("/access_token") for c in gw.gh.calls[n:])


def test_denied_and_failed_exchange_are_branded_failures(gw):
    a = person(gw)
    r = a.c.get("/auth/github/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    d = a.c.get(f"/auth/github/callback?error=access_denied&state={state}")
    assert d.status_code == 400 and "cancelled" in d.text and '"reason":"denied"' in d.text and "Back to Arachne" in d.text
    gw.gh.exchange_fail = True
    out = link(a, gw)
    assert out.status_code == 400 and "did not complete" in out.text and "bad_verification_code" not in out.text
    assert a.c.get("/v1/scm/github/status").json()["linked"] is False


# ---------------------------------------------------------------- repositories
def test_repos_require_a_link_and_return_only_safe_fields(gw):
    a = person(gw)
    r = a.c.get("/v1/scm/github/repos")
    assert r.status_code == 409 and r.json()["error"] == "github_not_linked"
    link(a, gw)
    j = a.c.get("/v1/scm/github/repos").json()
    assert len(j["repos"]) == 30 and j["has_more"] is True and j["page"] == 1
    first = j["repos"][0]
    assert set(first) == {"full_name", "name", "owner", "visibility", "language", "default_branch", "pushed_at", "archived",
                          "fork", "connected"}
    assert first["owner"] == "octo" and first["visibility"] == "private" and first["connected"] is False
    assert "LEAK" not in json.dumps(j) and TOKEN not in json.dumps(j)


def test_repo_paging_and_search(gw):
    a = person(gw)
    link(a, gw)
    p2 = a.c.get("/v1/scm/github/repos?page=2").json()
    assert [x["full_name"] for x in p2["repos"]] == [f"octo/app-{i:02d}" for i in range(30, 45)] and p2["has_more"] is False
    s = a.c.get("/v1/scm/github/repos?q=APP-4").json()
    assert [x["full_name"] for x in s["repos"]] == [f"octo/app-4{i}" for i in range(5)] and s["has_more"] is False
    s1 = a.c.get("/v1/scm/github/repos?q=app&per_page=10&page=2").json()
    assert len(s1["repos"]) == 10 and s1["has_more"] is True and s1["repos"][0]["full_name"] == "octo/app-10"
    assert a.c.get("/v1/scm/github/repos?q=zzz").json()["repos"] == []
    sent = [c for c in gw.gh.calls if c[1].startswith("https://api.github.com/user/repos")]
    assert all(c[2]["authorization"] == f"Bearer {TOKEN}" for c in sent)


# ---------------------------------------------------------------- one-click connect
def test_connect_creates_normal_connections_public_without_a_token_private_with_one(gw):
    a = person(gw)
    link(a, gw)
    gw.svc.scm_net = probe_net(private_names=["octo/app-00", "octo/app-05"])
    r = a.c.post("/v1/scm/github/connect", json={"repos": ["octo/app-01", "octo/app-05", "octo/app-01", "nobody/none"]})
    assert r.status_code == 200, r.text
    res = {x["full_name"]: x for x in r.json()["results"]}
    assert r.json()["connected"] == 2 and set(res) == {"octo/app-01", "octo/app-05", "nobody/none"}
    pub, priv = res["octo/app-01"]["connection"], res["octo/app-05"]["connection"]
    assert pub["visibility"] == "public" and pub["token"] is False and pub["fix_jobs"] is True and pub["provider"] == "github"
    assert priv["visibility"] == "private" and priv["token"] is True and priv["fix_jobs"] is False
    assert res["nobody/none"]["ok"] is False and res["nobody/none"]["error"] == "not_found"
    assert gw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN
    assert TOKEN not in r.text
    listed = a.c.get("/v1/scm/connections").json()                                # the ordinary list, unchanged
    assert {c["repo"] for c in listed} == {"octo/app-01", "octo/app-05"}
    repos = {x["full_name"]: x for x in a.c.get("/v1/scm/github/repos?q=app-0").json()["repos"]}
    assert repos["octo/app-01"]["connected"] is True and repos["octo/app-02"]["connected"] is False


def test_connect_validates_input(gw):
    a = person(gw)
    link(a, gw)
    assert a.c.post("/v1/scm/github/connect", json={"repos": []}).status_code == 422
    assert a.c.post("/v1/scm/github/connect", json={"repos": "octo/app-01"}).status_code == 422
    assert a.c.post("/v1/scm/github/connect", json={"repos": [f"o/r{i}" for i in range(21)]}).status_code == 422
    bad = a.c.post("/v1/scm/github/connect", json={"repos": ["../../etc/passwd", 5, "https://evil/x/y", "a/..", "../b", "./x"]}).json()["results"]
    assert [x["ok"] for x in bad] == [False] * 6 and all(x["error"] == "invalid_repo" for x in bad)
    assert a.c.get("/v1/scm/connections").json() == []


def test_post_and_delete_need_the_csrf_token(gw):
    a = person(gw)
    link(a, gw)
    bare = TestClient(gw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(a.c.cookies))
    assert bare.post("/v1/scm/github/connect", json={"repos": ["octo/app-01"]}).status_code == 403
    assert bare.delete("/v1/scm/github").status_code == 403
    assert bare.post("/v1/scaffold/publish", json={}).status_code == 403
    assert a.c.get("/v1/scm/github/status").json()["linked"] is True


def test_a_viewer_cannot_connect_but_can_remove_their_own_sign_in(gw):
    owner = person(gw)
    org, viewer, h = _org_member(gw, owner, "viewer")
    assert viewer.post("/v1/scm/github/connect", json={"repos": ["o/r"]}).status_code == 403
    assert viewer.delete("/v1/scm/github").status_code == 200
    assert viewer.post("/v1/scaffold/publish", json={"repo_name": "x"}).status_code == 403


# ---------------------------------------------------------------- isolation
def test_person_b_never_sees_person_a_token_or_repos(gw):
    a, b = person(gw), person(gw)
    link(a, gw)
    assert a.c.get("/v1/scm/github/status").json()["linked"] is True
    sb = b.c.get("/v1/scm/github/status").json()
    assert sb["linked"] is False and sb["login"] is None
    for path in ("/v1/scm/github/repos", "/v1/scm/github/owners"):
        r = b.c.get(path)
        assert r.status_code == 409 and r.json()["error"] == "github_not_linked"
    assert b.c.post("/v1/scm/github/connect", json={"repos": ["octo/app-01"]}).json()["error"] == "github_not_linked"
    # B asking for A's organisation is refused by the session layer before any secret is read
    r = b.c.get("/v1/scm/github/repos", headers={"x-tenant-id": a.tenant})
    assert r.status_code == 403 and TOKEN not in r.text
    assert G.link_secret_name(a.tenant, a.aid) != G.link_secret_name(b.tenant, b.aid)
    assert G.link_secret_name(a.tenant, a.aid) != G.link_secret_name(a.tenant, b.aid)      # per person, not per tenant
    # B unlinking does nothing to A
    assert b.c.delete("/v1/scm/github").status_code == 200
    assert a.c.get("/v1/scm/github/status").json()["linked"] is True


def test_the_same_person_has_a_separate_link_per_organisation(gw):
    a = person(gw)
    link(a, gw)
    org = gw.acc.create_org(a.aid, "org-" + uuid.uuid4().hex[:6])
    r = a.c.get("/v1/scm/github/status", headers={"x-tenant-id": org})
    assert r.status_code == 200 and r.json()["linked"] is False


def test_unlink_revokes_at_github_and_deletes_the_secret(gw):
    a = person(gw)
    link(a, gw)
    out = a.c.delete("/v1/scm/github")
    assert out.status_code == 200 and out.json() == {"revoked": True, "connections_cleared": 0}
    with pytest.raises(Exception): gw.svc.secret_store.get(G.link_secret_name(a.tenant, a.aid))
    rev = next(c for c in gw.gh.calls if c[0] == "DELETE")
    assert rev[1] == f"https://api.github.com/applications/{CLIENT_ID}/token" and rev[3] == {"access_token": TOKEN}
    assert rev[2]["authorization"].startswith("Basic ")
    assert a.c.get("/v1/scm/github/status").json()["linked"] is False
    assert a.c.delete("/v1/scm/github").json() == {"revoked": False, "connections_cleared": 0}   # idempotent


def test_unlink_also_clears_connection_secrets_holding_a_copy_of_the_token(gw):
    a = person(gw)
    link(a, gw)
    gw.svc.scm_net = probe_net(private_names=["octo/app-05"])
    conn = a.c.post("/v1/scm/github/connect", json={"repos": ["octo/app-05", "octo/app-01"]}).json()["results"]
    priv = next(x for x in conn if x["full_name"] == "octo/app-05")["connection"]
    own = a.c.post("/v1/scm/connections", json={"provider": "github", "repo": "someone/else", "token": "ghp_ownpersonaltoken0123456789"}).json()
    assert gw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN
    out = a.c.delete("/v1/scm/github").json()
    assert out["connections_cleared"] == 1
    with pytest.raises(Exception): gw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"]))
    assert gw.svc.secret_store.get(scm_secret_name(a.tenant, own["id"])) == "ghp_ownpersonaltoken0123456789"   # untouched
    listed = {c["repo"]: c for c in a.c.get("/v1/scm/connections").json()}
    assert listed["octo/app-05"]["token"] is False and listed["someone/else"]["token"] is True


def test_a_revoked_token_asks_to_continue_with_github_again(gw):
    a = person(gw)
    link(a, gw)
    gw.gh.token = "gho_somethingelse0000000000"
    r = a.c.get("/v1/scm/github/repos")
    assert r.status_code == 409 and r.json()["error"] == "github_reauth" and "Continue with GitHub" in r.json()["detail"]


# ---------------------------------------------------------------- vulnerability check of the generated manifest
def test_scaffold_reports_every_advisory_for_the_pinned_versions(gw):
    a = person(gw)
    j = a.c.post("/v1/scaffold", json=BODY).json()
    vc = j["vulnerability_check"]
    assert vc["checked"] is True and vc["total"] >= 1
    flask = next(x for x in vc["packages"] if x["name"] == "flask")
    assert flask["status"] == "vulnerable" and flask["advisories"][0]["id"] == "FIX-SCAF-2"
    assert set(flask["advisories"][0]) == {"id", "severity", "fixed", "summary"}
    assert next(x for x in vc["packages"] if x["name"] == "requests")["status"] in ("clean", "vulnerable")
    clean = a.c.post("/v1/scaffold", json={**BODY, "packages": [{"name": "requests", "version": "1.2.0"}]}).json()["vulnerability_check"]
    assert clean["total"] == 0 and clean["packages"][0]["status"] == "clean" and clean["checked"] is True
    gw.svc.vulns = None
    none = a.c.post("/v1/scaffold", json={**BODY, "packages": [{"name": "flask", "version": "1.0.0"}]}).json()["vulnerability_check"]
    assert none["checked"] is False and none["packages"][0]["status"] == "unchecked"          # never read as clean


# ---------------------------------------------------------------- create a repository and push
PUB = {**BODY, "repo_name": "my-demo", "private": True}


def test_publish_creates_the_repo_and_pushes_everything_in_one_commit(gw):
    a = person(gw)
    link(a, gw)
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 201, r.text
    j = r.json()
    assert j["repo"]["full_name"] == "octo/my-demo" and j["repo"]["visibility"] == "private" and j["files"] == 3
    assert j["repo"]["html_url"] == "https://github.com/octo/my-demo" and "vulnerability_check" in j
    full, body = gw.gh.created[0]
    assert full == "octo/my-demo" and body["private"] is True and body["name"] == "my-demo"
    kinds = [k for k, _ in gw.gh.commit_calls]
    assert kinds == ["tree", "commit", "ref"]                                      # one tree, one commit, one ref move
    tree = gw.gh.commit_calls[0][1]
    assert sorted(e["path"] for e in tree["tree"]) == [".gitignore", "README.md", "requirements.txt"]
    assert tree["base_tree"] == "b" * 40 and gw.gh.commit_calls[1][1]["parents"] == ["a" * 40]
    assert gw.gh.commit_calls[2][1] == {"sha": "d" * 40, "force": False}
    assert not any(c[0] in ("DELETE", "PUT") for c in gw.gh.calls if "api.github.com/repos" in c[1])
    assert TOKEN not in r.text
    # then "Connect it": the new repo is public/private as created and connects through the normal path
    gw.gh.repos.append(make_repo("octo/my-demo", private=True))
    gw.svc.scm_net = probe_net(private_names=["octo/my-demo"])
    c = a.c.post("/v1/scm/github/connect", json={"repos": ["octo/my-demo"]}).json()
    assert c["connected"] == 1


def test_publish_fails_clearly_when_the_name_exists_and_changes_nothing(gw):
    a = person(gw)
    link(a, gw)
    gw.gh.exists = {"octo/my-demo"}
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 409 and r.json()["error"] == "name_exists" and r.json()["field"] == "repo_name"
    assert "already exists" in r.json()["detail"] and gw.gh.commit_calls == [] and gw.gh.created == []


def test_publish_to_an_organisation_the_person_belongs_to(gw):
    a = person(gw)
    link(a, gw)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": "ACME", "private": False})
    assert r.status_code == 201 and r.json()["repo"]["full_name"] == "ACME/my-demo" and r.json()["repo"]["visibility"] == "public"
    assert any("/orgs/ACME/repos" in c[1] for c in gw.gh.calls)
    assert a.c.get("/v1/scm/github/owners").json()["owners"] == [{"login": "octo", "kind": "user"}, {"login": "acme", "kind": "org"}]


@pytest.mark.parametrize("owner", ["evil-org", "someone-else", "acme/../x", "a" * 80, "octo/../../x"])
def test_publish_refuses_owners_the_person_cannot_create_in(gw, owner):
    a = person(gw)
    link(a, gw)
    before = len(gw.gh.calls)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": owner})
    assert r.status_code == 403 and r.json()["error"] == "owner_not_allowed"
    assert gw.gh.created == [] and not any(c[0] != "GET" for c in gw.gh.calls[before:])


@pytest.mark.parametrize("name", ["", "has space", "-lead", "../x", "x/y", "a" * 101, "ends.git", "dots..x", "ünï", "x\n", ".hidden", None, 5])
def test_publish_validates_the_repository_name_strictly(gw, name):
    a = person(gw)
    link(a, gw)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "repo_name": name})
    assert r.status_code == 422 and r.json()["error"] == "invalid_repo_name" and r.json()["field"] == "repo_name"
    assert gw.gh.created == []


def test_publish_needs_a_link_and_a_valid_scaffold(gw):
    a = person(gw)
    assert a.c.post("/v1/scaffold/publish", json=PUB).json()["error"] == "github_not_linked"
    link(a, gw)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "language": "cobol"})
    assert r.status_code == 422 and r.json()["error"] == "language_not_supported" and gw.gh.created == []
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "private": "yes"}).json()["error"] == "invalid_private"


def test_publish_is_rate_limited(gw):
    a = person(gw)
    link(a, gw)
    gw.gh.exists = {"octo/my-demo"}
    codes = [a.c.post("/v1/scaffold/publish", json=PUB).status_code for _ in range(7)]
    assert codes[:5] == [409] * 5 and codes[5:] == [429, 429]


def test_a_half_finished_publish_names_the_repository(gw):
    a = person(gw)
    link(a, gw)
    orig = gw.gh.handle
    gw.gh.client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500, json={}) if req.url.path.endswith("/git/trees") else orig(req)))
    gw.svc.github_http = gw.gh.client
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 502 and r.json()["error"] == "publish_incomplete" and r.json()["repo"]["full_name"] == "octo/my-demo"
    assert "was created but the files could not be pushed" in r.json()["detail"]


# ---------------------------------------------------------------- the user's client is its own, narrow thing
def test_the_user_client_allowlist_and_force_ban_and_single_repo_writes():
    gh = G.GitHubUser(TOKEN, FakeGitHub().client)
    for m, p in [("DELETE", "/repos/o/r"), ("GET", "/repos/o/r/contents/x"), ("POST", "/repos/o/r/git/refs"), ("GET", "/graphql"),
                 ("PUT", "/repos/o/r/contents/x"), ("GET", "/repos/o/../x"), ("POST", "/user/keys"), ("PATCH", "/repos/o/r")]:
        with pytest.raises(PermissionError): gh.request(m, p)
    with pytest.raises(PermissionError): gh.request("POST", "/repos/o/r/git/trees", json_body={})      # no repo created yet
    gh.write_repo = "o/r"
    gh.request("POST", "/repos/o/r/git/trees", json_body={"tree": []})
    with pytest.raises(PermissionError): gh.request("POST", "/repos/o/other/git/trees", json_body={})   # another repo
    with pytest.raises(PermissionError): gh.request("PATCH", "/repos/o/r/git/refs/heads/main", json_body={"sha": "x", "force": True})
    assert "TOKEN" not in repr(gh) and TOKEN not in repr(gh)


def test_arachnes_own_guard_allowlist_is_untouched():
    from remediation.scm.guard import GitHubGuard, GuardViolation
    g = GitHubGuard("aadhi0612/vulnerabilities", dry_run=False)
    for m, p, b in [("POST", "/user/repos", {}), ("POST", "/orgs/x/repos", {}), ("GET", "/user", None), ("GET", "/user/repos", None),
                    ("POST", "/repos/aadhi0612/vulnerabilities/git/trees", {}), ("PATCH", "/repos/aadhi0612/vulnerabilities/git/refs/heads/main", {})]:
        with pytest.raises(GuardViolation): g.authorize(m, p, b)


def test_connect_page_github_flow_contract():
    """The shell: popup sign-in that only trusts its own origin, a same-tab fallback when the popup is blocked, the
    searchable repo list, the manual form kept behind a link, the vulnerability panel and the create-repo button. No
    innerHTML, no blocking dialogs."""
    from remediation.api import web_assets
    html = (web_assets.WEB / "app" / "index.html").read_text()
    for needle in ("Continue with GitHub", "window.open('/auth/github/start?mode=popup'", "ev.origin !== location.origin",
                   "ev.data.type !== 'arachne-github'", "location.assign('/auth/github/start?mode=redirect')", "Enter a URL instead",
                   "GitHub sign-in is not configured yet", "Connect selected", "/v1/scm/github/repos?page=", "Search your repositories",
                   "Vulnerability check", "No known vulnerabilities", "Create GitHub repository", "/v1/scaffold/publish", "Connect it",
                   "Scan it", "Scanning and fixing private repositories is not supported yet",
                   "scanning and automatic fix jobs support public repositories only for now"):
        assert needle in html, needle
    assert "innerHTML" not in html and "alert(" not in html and "postMessage('*'" not in html
    css = (web_assets.WEB / "static" / "app.css").read_text()
    assert ".ghrow" in css and ".vc-row" in css and "https://" not in css[css.index("Continue with GitHub"):]


def test_no_audit_record_carries_a_token(gw, monkeypatch):
    seen = []
    real = gw.svc.storage.audit
    monkeypatch.setattr(gw.svc.storage, "audit", lambda *a, **k: (seen.append((a, k)), real(*a, **k))[1])
    a = person(gw)
    link(a, gw)
    gw.svc.scm_net = probe_net(private_names=["octo/app-05"])
    a.c.post("/v1/scm/github/connect", json={"repos": ["octo/app-05", "octo/app-01"]})
    a.c.post("/v1/scaffold/publish", json=PUB)
    a.c.delete("/v1/scm/github")
    actions = [x[0][2] for x in seen]
    assert {"scm.github_link", "scm.connect", "scm.token_set", "scaffold.publish", "scm.github_unlink"} <= set(actions)
    assert TOKEN not in json.dumps(seen, default=str)
