# ruff: noqa: F811  (pytest fixtures imported from sibling test modules)
"""'Continue with Bitbucket' (Bitbucket Cloud): the OAuth code flow (state, single use, session binding), the 2-hour token
pair and its transparent refresh (refused refresh, cross-instance rotation), write-only token storage, workspace and
repository paging (and refusing a foreign `next` host), one-click connect, cross-tenant isolation, disconnect (no
revocation endpoint exists), and creating a repository from a scaffold with one multipart commit. Bitbucket is a fake
httpx transport; secrets are in memory. No network."""
import base64
import json
import logging
import re
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from remediation import bitbucket_link as L
from remediation.scm.probe import ScmNet
from remediation.secrets import MemorySecretStore, scm_secret_name
from test_metering_flow import w, person  # noqa: F401  (fixture + helpers)
from test_scaffold import BODY, FakeRegistry, vulns_for
from test_scm_connections import _org_member

TOKEN, REFRESH = "bbtoken-ACCESSTOKEN0123456789abcdef", "bbrefresh-REFRESHTOKEN0123456789abcdef"
CLIENT_ID, CLIENT_SECRET = "Xk3pQ9rT7vLm2NdWfA", "bb-consumer-secret-value-0123456789abcdef"
BASIC = "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()


def make_repo(full, private=False, branch="main", updated="2026-11-01T10:00:00.000000+00:00"):
    return {"full_name": full, "name": full.split("/")[1], "is_private": private, "language": "python", "mainbranch": {"name": branch},
            "updated_on": updated, "links": {"html": {"href": f"https://bitbucket.org/{full}"}, "clone": [{"href": "LEAK"}]},
            "owner": {"email": "LEAK", "uuid": "{x}"}, "workspace": {"slug": full.split("/")[0]}, "uuid": "{LEAK}"}


def parse_multipart(req: httpx.Request) -> dict:
    boundary = re.search(r"boundary=([^;]+)", req.headers["content-type"]).group(1)
    out = {}
    for part in req.content.decode().split("--" + boundary)[1:-1]:
        head, _, body = part.partition("\r\n\r\n")
        out[re.search(r'name="([^"]*)"', head).group(1)] = body[:-2] if body.endswith("\r\n") else body
    return out


class FakeBitbucket:
    """bitbucket.org's token endpoint and api.bitbucket.org/2.0 as an httpx MockTransport. Records every request."""
    def __init__(self, user="bbuser", repos=None, workspaces=("bbuser", "acme"), exists=()):
        self.user, self.workspaces, self.exists = user, list(workspaces), {e.lower() for e in exists}
        self.token, self.refresh, self.n = TOKEN, REFRESH, 0
        self.repos = repos if repos is not None else [make_repo(f"{user}/app-{i:02d}", private=i % 5 == 0) for i in range(45)]
        self.calls, self.created, self.commits = [], [], []
        self.exchange_fail, self.refresh_fail, self.refresh_status, self.expires_in = False, False, 400, 7200
        self.next_host, self.ws_page_size = "api.bitbucket.org", 1
        self.client = httpx.Client(transport=httpx.MockTransport(self.handle))

    def issue(self, rotate=True):
        if rotate:
            self.n += 1
            self.token, self.refresh = f"bbtoken-rotated{self.n:02d}ACCESS0123456789abc", f"bbrefresh-rotated{self.n:02d}REFRESH0123456789"
        return {"access_token": self.token, "refresh_token": self.refresh, "token_type": "bearer", "expires_in": self.expires_in,
                "scopes": "account repository:write pullrequest:write"}

    def handle(self, req: httpx.Request) -> httpx.Response:
        path, m, host = req.url.path, req.method, req.url.host
        form = parse_qs(req.content.decode()) if req.content and "x-www-form-urlencoded" in req.headers.get("content-type", "") else {}
        body = json.loads(req.content) if req.content and req.headers.get("content-type", "").startswith("application/json") else None
        self.calls.append((m, str(req.url), dict(req.headers), body or {k: v[0] for k, v in form.items()}))
        if host == "bitbucket.org" and path == "/site/oauth2/access_token":
            if req.headers.get("authorization") != BASIC: return httpx.Response(401, json={"error": "invalid_client"})
            g = form.get("grant_type", [""])[0]
            if g == "authorization_code":
                if self.exchange_fail or form.get("code", [""])[0] == "": return httpx.Response(400, json={"error": "invalid_grant"})
                return httpx.Response(200, json=self.issue(rotate=False))
            if g == "refresh_token":
                if self.refresh_status >= 500: return httpx.Response(self.refresh_status, text="upstream")
                if self.refresh_fail or form.get("refresh_token", [""])[0] != self.refresh:
                    return httpx.Response(400, json={"error": "invalid_grant", "error_description": "LEAKY"})
                return httpx.Response(200, json=self.issue())
        if host != "api.bitbucket.org" or not path.startswith("/2.0/"): return httpx.Response(404, json={})
        p = path[len("/2.0"):]
        if req.headers.get("authorization") != f"Bearer {self.token}": return httpx.Response(401, json={"error": {"message": "Bad credentials"}})
        q = parse_qs(urlsplit(str(req.url)).query)
        if p == "/user": return httpx.Response(200, json={"account_id": "557058:abc", "nickname": self.user, "display_name": "BB User", "email": "private@example.com"})
        if p == "/user/workspaces":
            page, size = int(q.get("page", ["1"])[0]), self.ws_page_size
            rows = [{"slug": s, "name": s.title(), "uuid": "{LEAK}"} for s in self.workspaces]
            out = {"values": rows[(page - 1) * size: page * size], "page": page}
            if page * size < len(rows):
                out["next"] = f"https://{self.next_host}/2.0/user/workspaces?pagelen=100&page={page + 1}"
            return httpx.Response(200, json=out)
        mm = re.fullmatch(r"/repositories/([^/]+)", p)
        if mm and m == "GET":
            if mm.group(1) not in self.workspaces: return httpx.Response(404, json={})
            rows = [x for x in self.repos if x["full_name"].startswith(mm.group(1) + "/")]
            qq = q.get("q", [""])[0]
            if qq:
                needle = re.fullmatch(r'name ~ "(.*)"', qq).group(1).lower()
                rows = [x for x in rows if needle in x["name"].lower()]
            page, size = int(q["page"][0]), int(q["pagelen"][0])
            self.last_query = {k: v[0] for k, v in q.items()}
            out = {"values": rows[(page - 1) * size: page * size], "page": page, "pagelen": size}
            if page * size < len(rows): out["next"] = f"https://{self.next_host}/2.0/repositories/{mm.group(1)}?page={page + 1}"
            return httpx.Response(200, json=out)
        mm = re.fullmatch(r"/repositories/([^/]+)/([^/]+)", p)
        if mm and m == "GET":
            r = next((x for x in self.repos if x["full_name"].lower() == f"{mm.group(1)}/{mm.group(2)}".lower()), None)
            if r or f"{mm.group(1)}/{mm.group(2)}".lower() in self.exists:
                return httpx.Response(200, json=r or make_repo(f"{mm.group(1)}/{mm.group(2)}"))
            return httpx.Response(404, json={"type": "error"})
        if mm and m == "POST":
            full = f"{mm.group(1)}/{mm.group(2)}"
            if full.lower() in self.exists:
                return httpx.Response(400, json={"type": "error", "error": {"message": "Repository with this Slug and Owner already exists."}})
            self.created.append((full, body))
            return httpx.Response(200, json=make_repo(full, private=body["is_private"]))
        mm = re.fullmatch(r"/repositories/([^/]+)/([^/]+)/src", p)
        if mm and m == "POST":
            self.commits.append((f"{mm.group(1)}/{mm.group(2)}", parse_multipart(req), req.headers["content-type"]))
            return httpx.Response(201, headers={"location": f"https://api.bitbucket.org/2.0/repositories/{mm.group(1)}/{mm.group(2)}/commit/{'d' * 40}"})
        return httpx.Response(404, json={})


def probe_net(private_names=()):
    """Anonymous visibility probe for Bitbucket: a repository is private (404) when listed, else public."""
    priv = {n.lower() for n in private_names}

    def http(req):
        name = req.url.path.split("/2.0/repositories/", 1)[1].lower()
        return httpx.Response(404, json={}) if name in priv else httpx.Response(200, json={"is_private": False})
    return ScmNet(resolver=lambda h: ["104.192.141.1"], http=httpx.Client(transport=httpx.MockTransport(http)), run=lambda *a, **k: None)


@pytest.fixture()
def bw(w):
    store = MemorySecretStore()
    store.put("bitbucket_oauth_client_id", CLIENT_ID)
    store.put("bitbucket_oauth_client_secret", CLIENT_SECRET)
    w.svc.secrets = w.svc.secret_store = store
    w.bb = FakeBitbucket()
    w.svc.bitbucket_http = w.bb.client
    w.svc.scm_net = probe_net()
    w.svc.registry, w.svc.vulns = FakeRegistry(), vulns_for("python")
    return w


def link(p, mode="popup", follow=False):
    r = p.c.get(f"/auth/bitbucket/start?mode={mode}", follow_redirects=False)
    assert r.status_code == 302, r.text
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    return p.c.get(f"/auth/bitbucket/callback?code=abc123&state={state}", follow_redirects=follow)


def stored(w, tenant, aid):
    return json.loads(w.svc.secret_store.get(L.link_secret_name(tenant, aid)))


def expire(w, tenant, aid, **over):
    d = {**stored(w, tenant, aid), "exp": time.time() - 5, **over}
    w.svc.secret_store.put(L.link_secret_name(tenant, aid), json.dumps(d))


def token_calls(bw, grant=None):
    return [c for c in bw.bb.calls if c[1].endswith("/site/oauth2/access_token") and (grant is None or c[3].get("grant_type") == grant)]


# ---------------------------------------------------------------- configuration (missing config path)
def test_unconfigured_is_a_plain_note_not_an_error(w):
    a = person(w)
    w.svc.secrets = w.svc.secret_store = MemorySecretStore()
    assert a.c.get("/v1/scm/bitbucket/status").json() == {"configured": False, "linked": False, "expired": False, "login": None,
                                                         "redirect_uri": "https://wb.test/auth/bitbucket/callback"}
    r = a.c.get("/auth/bitbucket/start", follow_redirects=False)
    assert r.status_code == 200 and "Bitbucket sign-in is not configured yet" in r.text and "bitbucket.org/site/oauth2" not in r.text
    assert '"reason":"not_configured"' in r.text and '"type":"arachne-bitbucket"' in r.text
    assert "__Host-bb-link" not in r.headers.get("set-cookie", "")
    for placeholder in ("not-configured", ""):
        w.svc.secrets.put("bitbucket_oauth_client_id", placeholder or " ")
        w.svc.secrets.put("bitbucket_oauth_client_secret", "not-configured")
        assert a.c.get("/v1/scm/bitbucket/status").json()["configured"] is False
    assert a.c.post("/v1/scaffold/publish", json={**BODY, "provider": "bitbucket", "repo_name": "x"}).json()["error"] == "bitbucket_not_linked"


def test_secret_names_can_be_overridden_by_environment():
    store = MemorySecretStore()
    store.put("custom-id", CLIENT_ID); store.put("custom-secret", CLIENT_SECRET)

    class Svc: secrets = store
    assert L.load_config(Svc, {}) is None
    cfg = L.load_config(Svc, {"BITBUCKET_OAUTH_CLIENT_ID_SECRET_NAME": "custom-id", "BITBUCKET_OAUTH_CLIENT_SECRET_SECRET_NAME": "custom-secret"})
    assert cfg is not None and cfg.client_id == CLIENT_ID and CLIENT_SECRET not in repr(cfg)


def test_start_requires_a_signed_in_person(bw):
    anon = TestClient(bw.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/auth/bitbucket/start", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/auth/login"
    assert anon.get("/v1/scm/bitbucket/repos").status_code == 401
    assert anon.get("/v1/scm/bitbucket/status").status_code == 401


# ---------------------------------------------------------------- the flow
def test_start_redirects_to_bitbucket_without_scope_or_pkce_and_with_a_sealed_cookie(bw):
    a = person(bw)
    r = a.c.get("/auth/bitbucket/start", follow_redirects=False)
    u = urlsplit(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert f"{u.scheme}://{u.netloc}{u.path}" == "https://bitbucket.org/site/oauth2/authorize"
    assert q["client_id"] == CLIENT_ID and q["response_type"] == "code" and len(q["state"]) >= 32
    assert set(q) == {"client_id", "response_type", "state"}          # no scope, no PKCE, no redirect_uri (the consumer's own callback)
    assert CLIENT_SECRET not in r.headers["location"]
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-bb-link=") and "HttpOnly" in sc and "SameSite=lax" in sc and "Secure" in sc and q["state"] not in sc


def test_callback_stores_the_pair_write_only_and_the_popup_page_names_the_exact_origin(bw, caplog):
    a = person(bw)
    caplog.set_level(logging.DEBUG)
    r = link(a)
    assert r.status_code == 200 and 'window.opener.postMessage({"type":"arachne-bitbucket","ok":true},"https://wb.test")' in r.text
    assert "Bitbucket connected" in r.text and "'*'" not in r.text
    d = stored(bw, a.tenant, a.aid)
    assert d["token"] == TOKEN and d["refresh"] == REFRESH and d["login"] == "bbuser" and d["expired"] is False
    assert d["exp"] > time.time() + 7000
    assert L.link_secret_name(a.tenant, a.aid).startswith(f"remediation/tenants/{a.tenant}/scm/bitbucket-oauth-")
    ex = token_calls(bw, "authorization_code")[0]
    assert ex[2]["authorization"] == BASIC and ex[3] == {"grant_type": "authorization_code", "code": "abc123"}   # Basic auth, nothing else
    for blob in (r.text, str(r.headers), caplog.text, a.c.get("/v1/scm/bitbucket/status").text):
        assert TOKEN not in blob and REFRESH not in blob and CLIENT_SECRET not in blob
    st = a.c.get("/v1/scm/bitbucket/status").json()
    assert st["linked"] is True and st["expired"] is False and st["login"] == "bbuser"


def test_redirect_mode_returns_to_the_connect_page(bw):
    r = link(person(bw), mode="redirect")
    assert r.status_code == 303 and r.headers["location"] == "/app?bitbucket=ok#connect"


def test_state_mismatch_is_refused_and_stores_nothing(bw):
    a = person(bw)
    a.c.get("/auth/bitbucket/start", follow_redirects=False)
    r = a.c.get("/auth/bitbucket/callback?code=abc&state=not-the-state")
    assert r.status_code == 400 and "Your Bitbucket link expired" in r.text and '"ok":false' in r.text
    with pytest.raises(Exception): bw.svc.secret_store.get(L.link_secret_name(a.tenant, a.aid))
    assert token_calls(bw) == []
    assert a.c.get("/auth/bitbucket/callback?code=abc").status_code == 400


def test_a_missing_cookie_or_another_browsers_state_is_refused(bw):
    a, b = person(bw), person(bw)
    r = a.c.get("/auth/bitbucket/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    bare = TestClient(bw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    assert bare.get(f"/auth/bitbucket/callback?code=x&state={state}").status_code == 400
    forged = TestClient(bw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(b.c.cookies))
    forged.cookies.set("__Host-bb-link", a.c.cookies.get("__Host-bb-link"), path="/")
    assert forged.get(f"/auth/bitbucket/callback?code=x&state={state}").status_code == 400
    with pytest.raises(Exception): bw.svc.secret_store.get(L.link_secret_name(b.tenant, b.aid))


def test_a_gitlab_state_cookie_is_not_a_bitbucket_one(bw):
    a = person(bw)
    bw.svc.secrets.put("gitlab_oauth_client_id", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
    bw.svc.secrets.put("gitlab_oauth_client_secret", "gloas-client-secret-value-0123456789")
    r = a.c.get("/auth/gitlab/start", follow_redirects=False)
    gl_state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    a.c.cookies.set("__Host-bb-link", a.c.cookies.get("__Host-gl-link"), path="/")           # a valid GitLab state cookie under our name
    assert a.c.get(f"/auth/bitbucket/callback?code=x&state={gl_state}").status_code == 400
    assert token_calls(bw) == []


def test_replaying_a_used_state_is_refused(bw):
    a = person(bw)
    r = a.c.get("/auth/bitbucket/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    cookie = a.c.cookies.get("__Host-bb-link")
    assert a.c.get(f"/auth/bitbucket/callback?code=abc&state={state}").status_code == 200
    n = len(token_calls(bw))
    a.c.cookies.set("__Host-bb-link", cookie, path="/")
    assert a.c.get(f"/auth/bitbucket/callback?code=abc&state={state}").status_code == 400
    assert len(token_calls(bw)) == n


def test_denied_and_failed_exchange_are_branded_failures(bw):
    a = person(bw)
    r = a.c.get("/auth/bitbucket/start", follow_redirects=False)
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    d = a.c.get(f"/auth/bitbucket/callback?error=access_denied&state={state}")
    assert d.status_code == 400 and "cancelled" in d.text and '"reason":"denied"' in d.text and "Back to Arachne" in d.text
    bw.bb.exchange_fail = True
    out = link(a)
    assert out.status_code == 400 and "did not complete" in out.text and "invalid_grant" not in out.text
    assert a.c.get("/v1/scm/bitbucket/status").json()["linked"] is False


# ---------------------------------------------------------------- workspaces and repositories (paging)
def test_workspaces_follow_next_pages_on_the_api_host_only(bw):
    a = person(bw)
    link(a)
    assert a.c.get("/v1/scm/bitbucket/owners").json()["owners"] == [
        {"login": "bbuser", "kind": "org", "name": "Bbuser"}, {"login": "acme", "kind": "org", "name": "Acme"}]
    pages = [c for c in bw.bb.calls if "/2.0/user/workspaces" in c[1]]
    assert len(pages) == 2 and "pagelen=100" in pages[0][1] and "page=2" in pages[1][1]
    # a `next` that points at another host is never followed (and never sent the token)
    bw.bb.next_host = "evil.example.com"
    n = len(bw.bb.calls)
    owners = a.c.get("/v1/scm/bitbucket/owners").json()["owners"]
    assert [o["login"] for o in owners] == ["bbuser"]
    assert not any("evil.example.com" in c[1] for c in bw.bb.calls)
    assert len([c for c in bw.bb.calls[n:] if "/2.0/user/workspaces" in c[1]]) == 1


def test_next_page_helper_refuses_foreign_hosts_paths_and_schemes():
    bb = L.BitbucketUser({"token": TOKEN, "exp": time.time() + 3000}, FakeBitbucket().client)
    good = {"next": "https://api.bitbucket.org/2.0/workspaces?page=2&role=member"}
    assert bb.next_page(good, "/workspaces") == ("/workspaces", {"page": "2", "role": "member"})
    for nxt in ("https://evil.example.com/2.0/workspaces?page=2", "http://api.bitbucket.org/2.0/workspaces?page=2",
                "https://api.bitbucket.org.evil.example.com/2.0/workspaces", "https://u:p@api.bitbucket.org/2.0/workspaces",
                "https://api.bitbucket.org:8443/2.0/workspaces", "https://api.bitbucket.org/2.0/user", "//api.bitbucket.org/2.0/workspaces", 5, None):
        assert bb.next_page({"next": nxt}, "/workspaces") is None


def test_repos_require_a_link_and_return_only_safe_fields(bw):
    a = person(bw)
    r = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")
    assert r.status_code == 409 and r.json()["error"] == "bitbucket_not_linked"
    link(a)
    j = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").json()
    assert len(j["repos"]) == 30 and j["has_more"] is True and j["page"] == 1 and j["workspace"] == "bbuser"
    first = j["repos"][0]
    assert set(first) == {"full_name", "name", "owner", "visibility", "language", "default_branch", "pushed_at", "archived", "fork",
                          "html_url", "connected"}
    assert first["owner"] == "bbuser" and first["visibility"] == "private" and first["connected"] is False
    assert first["default_branch"] == "main" and first["html_url"] == "https://bitbucket.org/bbuser/app-00"
    assert "LEAK" not in json.dumps(j) and TOKEN not in json.dumps(j)
    q = bw.bb.last_query
    assert q["role"] == "member" and q["pagelen"] == "30" and q["sort"] == "-updated_on"
    d = a.c.get("/v1/scm/bitbucket/repos").json()                      # no workspace: the person's first one
    assert d["workspace"] == "bbuser" and len(d["repos"]) == 30


def test_repo_paging_search_and_workspace_validation(bw):
    a = person(bw)
    link(a)
    p2 = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser&page=2").json()
    assert [x["full_name"] for x in p2["repos"]] == [f"bbuser/app-{i:02d}" for i in range(30, 45)] and p2["has_more"] is False
    s = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser&q=APP-4").json()
    assert [x["full_name"] for x in s["repos"]] == [f"bbuser/app-4{i}" for i in range(5)] and s["has_more"] is False
    assert bw.bb.last_query["q"] == 'name ~ "APP-4"'
    s1 = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser&q=app&per_page=10&page=2").json()
    assert len(s1["repos"]) == 10 and s1["has_more"] is True and s1["repos"][0]["full_name"] == "bbuser/app-10"
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser&q=zzz").json()["repos"] == []
    inj = a.c.get('/v1/scm/bitbucket/repos?workspace=bbuser&q=x%22%20OR%20name%20~%20%22').json()       # quotes are stripped
    assert bw.bb.last_query["q"] == 'name ~ "x OR name"'
    assert inj["repos"] == []
    for bad in ("../x", "a/b", "x%00", "a" * 101, "a..b", "..", "-a", "a-", ".a", "a.", "a%20b", "a%2Fb"):
        assert a.c.get(f"/v1/scm/bitbucket/repos?workspace={bad}").status_code in (404, 422), bad
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=strangers").json()["error"] == "workspace_not_found"
    sent = [c for c in bw.bb.calls if "/2.0/repositories/bbuser?" in c[1]]
    assert sent and all(c[2]["authorization"] == f"Bearer {TOKEN}" for c in sent)


# ---------------------------------------------------------------- one-click connect
def test_connect_creates_normal_connections_public_without_a_token_private_with_one(bw):
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-00", "bbuser/app-05"])
    r = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-01", "bbuser/app-05", "bbuser/app-01", "nobody/none"]})
    assert r.status_code == 200, r.text
    res = {x["full_name"]: x for x in r.json()["results"]}
    assert r.json()["connected"] == 2 and set(res) == {"bbuser/app-01", "bbuser/app-05", "nobody/none"}
    pub, priv = res["bbuser/app-01"]["connection"], res["bbuser/app-05"]["connection"]
    assert pub["provider"] == "bitbucket" and pub["visibility"] == "public" and pub["token"] is False and pub["fix_jobs"] is True
    assert priv["visibility"] == "private" and priv["token"] is True and priv["fix_jobs"] is False and priv["pr"] == "enabled"
    assert res["nobody/none"]["ok"] is False and res["nobody/none"]["error"] == "not_found"
    assert bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN          # its own copy of the token
    assert TOKEN not in r.text and REFRESH not in r.text
    assert {c["repo"] for c in a.c.get("/v1/scm/connections").json()} == {"bitbucket.org/bbuser/app-01", "bitbucket.org/bbuser/app-05"}
    repos = {x["full_name"]: x for x in a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser&q=app-0").json()["repos"]}
    assert repos["bbuser/app-01"]["connected"] is True and repos["bbuser/app-02"]["connected"] is False


def test_the_private_connection_keeps_the_honest_wording_and_the_adapter_sends_bearer(bw):
    from remediation.scm.bitbucket import BitbucketAdapter
    from remediation.scm.guard import ConnectionGuard
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-05"])
    priv = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-05"]}).json()["results"][0]["connection"]
    assert priv["fix_jobs"] is False                                    # "scanning/fixing private repositories is not supported yet"
    seen = []
    client = httpx.Client(transport=httpx.MockTransport(lambda req: (seen.append(req), httpx.Response(200, json={"mainbranch": {"name": "main"}}))[1]))
    tok = bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"]))
    BitbucketAdapter(lambda: tok, ConnectionGuard("bitbucket", "bbuser/app-05"), client=client, sleep=lambda s: None).get_repo("bbuser/app-05")
    assert seen[0].headers["authorization"] == f"Bearer {TOKEN}" and "Basic" not in seen[0].headers["authorization"]


def test_connect_validates_input(bw):
    a = person(bw)
    link(a)
    assert a.c.post("/v1/scm/bitbucket/connect", json={"repos": []}).status_code == 422
    assert a.c.post("/v1/scm/bitbucket/connect", json={"repos": "w/r"}).status_code == 422
    assert a.c.post("/v1/scm/bitbucket/connect", json={"repos": [f"o/r{i}" for i in range(21)]}).status_code == 422
    bad = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["../../etc/passwd", 5, "https://evil/x/y", "a/..", "../b", "x", "a/b/c"]}).json()["results"]
    assert [x["ok"] for x in bad] == [False] * 7 and all(x["error"] == "invalid_repo" for x in bad)
    assert a.c.get("/v1/scm/connections").json() == []


def test_post_and_delete_need_the_csrf_token(bw):
    a = person(bw)
    link(a)
    bare = TestClient(bw.app, base_url="https://wb.test", raise_server_exceptions=False, cookies=dict(a.c.cookies))
    assert bare.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-01"]}).status_code == 403
    assert bare.delete("/v1/scm/bitbucket").status_code == 403
    assert bare.post("/v1/scaffold/publish", json={"provider": "bitbucket"}).status_code == 403
    assert a.c.get("/v1/scm/bitbucket/status").json()["linked"] is True


def test_a_viewer_cannot_connect_but_can_remove_their_own_sign_in(bw):
    owner = person(bw)
    org, viewer, h = _org_member(bw, owner, "viewer")
    assert viewer.post("/v1/scm/bitbucket/connect", json={"repos": ["o/r"]}).status_code == 403
    assert viewer.delete("/v1/scm/bitbucket").status_code == 200
    assert viewer.post("/v1/scaffold/publish", json={"provider": "bitbucket", "repo_name": "x"}).status_code == 403


# ---------------------------------------------------------------- the 2-hour token: refresh and refresh failure
def test_an_expiring_token_is_refreshed_before_the_call_and_the_new_pair_is_written_back(bw):
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-05"])
    priv = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-05"]}).json()["results"][0]["connection"]
    expire(bw, a.tenant, a.aid)
    n = len(bw.bb.calls)
    r = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")
    assert r.status_code == 200 and len(r.json()["repos"]) == 30
    calls = bw.bb.calls[n:]
    assert calls[0][1].endswith("/site/oauth2/access_token") and calls[0][3] == {"grant_type": "refresh_token", "refresh_token": REFRESH}
    assert calls[0][2]["authorization"] == BASIC
    assert calls[1][2]["authorization"] == f"Bearer {bw.bb.token}" and bw.bb.token != TOKEN        # the call used the new token
    d = stored(bw, a.tenant, a.aid)
    assert d["token"] == bw.bb.token and d["refresh"] == bw.bb.refresh and d["exp"] > time.time() + 7000 and d["login"] == "bbuser"
    assert bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == bw.bb.token           # the connection's copy follows
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").status_code == 200
    assert len(token_calls(bw, "refresh_token")) == 1                                              # one refresh only
    assert REFRESH not in r.text and bw.bb.token not in r.text


def test_a_401_from_bitbucket_triggers_one_refresh_and_a_retry(bw):
    a = person(bw)
    link(a)
    bw.bb.token = "bbtoken-revokedthenreissued0000000"       # server no longer accepts the stored token ...
    r = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")  # ... but the refresh token still works
    assert r.status_code == 200 and stored(bw, a.tenant, a.aid)["token"] == bw.bb.token


def test_a_failed_refresh_marks_the_link_expired_and_asks_to_reconnect(bw):
    a = person(bw)
    link(a)
    expire(bw, a.tenant, a.aid)
    bw.bb.refresh_fail = True
    r = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")
    assert r.status_code == 409 and r.json()["error"] == "bitbucket_reauth" and "Continue with Bitbucket" in r.json()["detail"]
    assert "LEAKY" not in r.text and REFRESH not in r.text
    st = a.c.get("/v1/scm/bitbucket/status").json()
    assert st == {"configured": True, "linked": False, "expired": True, "login": "bbuser",
                  "redirect_uri": "https://wb.test/auth/bitbucket/callback"}
    assert stored(bw, a.tenant, a.aid)["refresh"] == ""
    n = len(bw.bb.calls)
    for path in ("/v1/scm/bitbucket/repos", "/v1/scm/bitbucket/owners"):
        assert a.c.get(path).json()["error"] == "bitbucket_reauth"
    assert a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-01"]}).json()["error"] == "bitbucket_reauth"
    assert a.c.post("/v1/scaffold/publish", json={**BODY, "provider": "bitbucket", "repo_name": "x"}).json()["error"] == "bitbucket_reauth"
    assert len(bw.bb.calls) == n                                                      # nothing more is sent to Bitbucket
    bw.bb.refresh_fail = False
    assert link(a).status_code == 200 and a.c.get("/v1/scm/bitbucket/status").json()["linked"] is True    # reconnecting heals it
    assert a.c.delete("/v1/scm/bitbucket").status_code == 200


def test_a_transient_refresh_error_does_not_expire_the_link(bw):
    a = person(bw)
    link(a)
    expire(bw, a.tenant, a.aid)
    bw.bb.refresh_status = 503
    r = a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")
    assert r.status_code == 502 and r.json()["error"] == "bitbucket_unreachable"
    assert a.c.get("/v1/scm/bitbucket/status").json()["linked"] is True
    bw.bb.refresh_status = 400
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").status_code == 200


def test_reconnecting_after_expiry_heals_a_private_connections_token_copy(bw):
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-05"])
    priv = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-05"]}).json()["results"][0]["connection"]
    expire(bw, a.tenant, a.aid)
    bw.bb.refresh_fail = True
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").json()["error"] == "bitbucket_reauth"
    assert bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == TOKEN                 # dead copy
    bw.bb.refresh_fail = False
    bw.bb.token = "bbtoken-reconnected000000000000"
    bw.bb.issue = lambda rotate=True: {"access_token": bw.bb.token, "refresh_token": "bbrefresh-reconnected0000000", "expires_in": 7200}
    assert link(a).status_code == 200
    assert bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"])) == "bbtoken-reconnected000000000000"
    assert a.c.delete("/v1/scm/bitbucket").json()["connections_cleared"] == 1


def test_a_token_without_a_refresh_token_expires_cleanly(bw):
    a = person(bw)
    link(a)
    expire(bw, a.tenant, a.aid, refresh="")
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").json()["error"] == "bitbucket_reauth"
    assert a.c.get("/v1/scm/bitbucket/status").json()["expired"] is True


def test_a_refresh_response_without_a_new_refresh_token_keeps_the_old_one(bw):
    a = person(bw)
    link(a)
    expire(bw, a.tenant, a.aid)
    bw.bb.issue = lambda rotate=True: (setattr(bw.bb, "token", "bbtoken-norotate0000000000000"),
                                       {"access_token": bw.bb.token, "expires_in": 7200})[1]
    assert a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser").status_code == 200
    d = stored(bw, a.tenant, a.aid)
    assert d["token"] == "bbtoken-norotate0000000000000" and d["refresh"] == REFRESH


def test_a_refused_refresh_does_not_clobber_a_pair_another_instance_already_rotated():
    stored_now = {"token": "bbtoken-newer00000000000000", "refresh": "bbrefresh-newer0000000000", "exp": time.time() + 7000,
                  "login": "bbuser", "expired": False}
    saved = []
    mine = {"token": TOKEN, "refresh": REFRESH, "exp": time.time() - 5, "login": "bbuser", "expired": False}
    fake = FakeBitbucket(); fake.refresh_fail = True; fake.token = stored_now["token"]
    cfg = L.OAuthConfig(CLIENT_ID, CLIENT_SECRET)
    bb = L.BitbucketUser(mine, fake.client, cfg=cfg, redirect_uri="x", save=saved.append, reload=lambda: stored_now)
    # reload() returns the newer pair on the first look (inside the lock) -> adopted without calling Bitbucket at all
    assert bb.user()["login"] == "bbuser" and bb.token == stored_now["token"] and saved == []
    assert not any(c[1].endswith("/access_token") for c in fake.calls)
    # a stale reload at first, newer only after Bitbucket refuses: still adopted, never marked expired
    seq = iter([None, stored_now, stored_now])
    bb2 = L.BitbucketUser(dict(mine), fake.client, cfg=cfg, redirect_uri="x", save=saved.append, reload=lambda: next(seq))
    bb2._refresh()
    assert bb2.token == stored_now["token"] and saved == []


# ---------------------------------------------------------------- isolation
def test_person_b_never_sees_person_a_token_or_repositories(bw):
    a, b = person(bw), person(bw)
    link(a)
    sb = b.c.get("/v1/scm/bitbucket/status").json()
    assert sb["linked"] is False and sb["login"] is None
    for path in ("/v1/scm/bitbucket/repos?workspace=bbuser", "/v1/scm/bitbucket/owners"):
        r = b.c.get(path)
        assert r.status_code == 409 and r.json()["error"] == "bitbucket_not_linked"
    assert b.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-01"]}).json()["error"] == "bitbucket_not_linked"
    assert b.c.post("/v1/scaffold/publish", json={**BODY, "provider": "bitbucket", "repo_name": "x"}).json()["error"] == "bitbucket_not_linked"
    r = b.c.get("/v1/scm/bitbucket/repos?workspace=bbuser", headers={"x-tenant-id": a.tenant})
    assert r.status_code == 403 and TOKEN not in r.text
    assert L.link_secret_name(a.tenant, a.aid) != L.link_secret_name(b.tenant, b.aid)
    assert L.link_secret_name(a.tenant, a.aid) != L.link_secret_name(a.tenant, b.aid)
    from remediation import github_link as G
    from remediation import gitlab_link as GL
    assert len({L.link_secret_name(a.tenant, a.aid), G.link_secret_name(a.tenant, a.aid), GL.link_secret_name(a.tenant, a.aid)}) == 3
    assert b.c.delete("/v1/scm/bitbucket").status_code == 200
    assert a.c.get("/v1/scm/bitbucket/status").json()["linked"] is True


def test_the_same_person_has_a_separate_link_per_organisation(bw):
    a = person(bw)
    link(a)
    org = bw.acc.create_org(a.aid, "org-" + "abc123")
    r = a.c.get("/v1/scm/bitbucket/status", headers={"x-tenant-id": org})
    assert r.status_code == 200 and r.json()["linked"] is False


# ---------------------------------------------------------------- disconnect
def test_unlink_deletes_the_secret_and_invents_no_revocation_call(bw):
    a = person(bw)
    link(a)
    n = len(bw.bb.calls)
    out = a.c.delete("/v1/scm/bitbucket")
    assert out.status_code == 200 and out.json() == {"revoked": False, "connections_cleared": 0}
    with pytest.raises(Exception): bw.svc.secret_store.get(L.link_secret_name(a.tenant, a.aid))
    assert len(bw.bb.calls) == n                                       # nothing at all is sent to Bitbucket
    assert a.c.get("/v1/scm/bitbucket/status").json()["linked"] is False
    assert a.c.delete("/v1/scm/bitbucket").json() == {"revoked": False, "connections_cleared": 0}


def test_unlink_also_clears_connection_secrets_holding_a_copy_of_the_token(bw):
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-05"])
    conn = a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-05", "bbuser/app-01"]}).json()["results"]
    priv = next(x for x in conn if x["full_name"] == "bbuser/app-05")["connection"]
    own = a.c.post("/v1/scm/connections", json={"provider": "bitbucket", "repo": "someone/else", "token": "bbtoken-ownpersonaltoken0123456789"}).json()
    out = a.c.delete("/v1/scm/bitbucket").json()
    assert out["connections_cleared"] == 1
    with pytest.raises(Exception): bw.svc.secret_store.get(scm_secret_name(a.tenant, priv["id"]))
    assert bw.svc.secret_store.get(scm_secret_name(a.tenant, own["id"])) == "bbtoken-ownpersonaltoken0123456789"
    listed = {c["repo"]: c for c in a.c.get("/v1/scm/connections").json()}
    assert listed["bitbucket.org/bbuser/app-05"]["token"] is False and listed["bitbucket.org/someone/else"]["token"] is True


# ---------------------------------------------------------------- create a repository and push
PUB = {**BODY, "provider": "bitbucket", "repo_name": "my-demo", "private": True, "owner": "bbuser"}


def test_publish_creates_the_repository_and_pushes_everything_in_one_multipart_commit(bw):
    a = person(bw)
    link(a)
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 201, r.text
    j = r.json()
    assert j["repo"]["full_name"] == "bbuser/my-demo" and j["repo"]["visibility"] == "private" and j["files"] == 3
    assert j["repo"]["html_url"] == "https://bitbucket.org/bbuser/my-demo" and j["repo"]["commit"] == "d" * 40 and "vulnerability_check" in j
    full, body = bw.bb.created[0]
    assert full == "bbuser/my-demo" and body == {"scm": "git", "is_private": True, "name": "my-demo"}
    assert len(bw.bb.commits) == 1                                            # one commit
    ws_repo, form, ctype = bw.bb.commits[0]
    assert ws_repo == "bbuser/my-demo" and ctype.startswith("multipart/form-data")
    assert form["branch"] == "main" and form["message"] and set(form) == {"message", "branch", "/.gitignore", "/README.md", "/requirements.txt"}
    assert "files" not in form and "parents" not in form
    assert not any(x[0] in ("DELETE", "PUT", "PATCH") for x in bw.bb.calls if "/2.0/" in x[1])
    assert TOKEN not in r.text
    bw.bb.repos.append(make_repo("bbuser/my-demo", private=True))                        # then "Connect it" through the normal path
    bw.svc.scm_net = probe_net(private_names=["bbuser/my-demo"])
    assert a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/my-demo"]}).json()["connected"] == 1


def test_publish_fails_clearly_when_the_name_exists_and_changes_nothing(bw):
    a = person(bw)
    link(a)
    bw.bb.exists = {"bbuser/my-demo"}
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 409 and r.json()["error"] == "name_exists" and r.json()["field"] == "repo_name"
    assert "already exists" in r.json()["detail"] and bw.bb.commits == [] and bw.bb.created == []
    # even if it is created between the check and the POST, Bitbucket's own refusal is reported the same way
    bw.bb.exists = set()
    orig = bw.bb.handle
    state = {"hit": 0}

    def late(req):
        if req.method == "GET" and req.url.path.endswith("/bbuser/my-demo") and not state["hit"]:
            state["hit"] = 1; return httpx.Response(404, json={})
        if req.method == "POST" and req.url.path.endswith("/bbuser/my-demo"):
            return httpx.Response(400, json={"error": {"message": "Repository with this Slug and Owner already exists."}})
        return orig(req)
    bw.svc.bitbucket_http = httpx.Client(transport=httpx.MockTransport(late))
    assert a.c.post("/v1/scaffold/publish", json=PUB).json()["error"] == "name_exists"


def test_a_403_on_the_name_check_is_name_exists_and_a_403_on_create_names_the_admin_permission(bw):
    a = person(bw)
    link(a)
    orig = bw.bb.handle
    bw.svc.bitbucket_http = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(403, json={}) if req.method == "GET" and req.url.path.endswith("/bbuser/my-demo") else orig(req)))
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 409 and r.json()["error"] == "name_exists" and bw.bb.created == []
    bw.svc.bitbucket_http = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(403, json={}) if req.method == "POST" and req.url.path.endswith("/bbuser/my-demo") else orig(req)))
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 403 and r.json()["error"] == "bitbucket_forbidden" and "Repositories: Admin" in r.json()["detail"]


def test_publish_requires_a_workspace_the_person_belongs_to(bw):
    a = person(bw)
    link(a)
    assert a.c.post("/v1/scaffold/publish", json={k: v for k, v in PUB.items() if k != "owner"}).json()["error"] == "owner_required"
    ok = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": "ACME", "private": False})
    assert ok.status_code == 201 and ok.json()["repo"]["full_name"] == "acme/my-demo" and ok.json()["repo"]["visibility"] == "public"
    assert bw.bb.created[0][1]["is_private"] is False


@pytest.mark.parametrize("owner", ["evil-ws", "someone-else", "acme/../x", "a" * 120, "bbuser/../../x", "acme/sub", "../acme"])
def test_publish_refuses_workspaces_the_person_is_not_in(bw, owner):
    a = person(bw)
    link(a)
    before = len(bw.bb.calls)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "owner": owner})
    assert r.status_code == 403 and r.json()["error"] == "owner_not_allowed"
    assert bw.bb.created == [] and not any(c[0] != "GET" for c in bw.bb.calls[before:])


@pytest.mark.parametrize("name", ["", "has space", "-lead", "../x", "x/y", "a" * 101, "ends.git", "dots..x", "x\n", ".hidden", "has.dot", None, 5])
def test_publish_validates_the_name_strictly(bw, name):
    a = person(bw)
    link(a)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "repo_name": name})
    assert r.status_code == 422 and r.json()["error"] == "invalid_repo_name" and bw.bb.created == []


def test_publish_provider_dispatch_and_validation(bw):
    a = person(bw)
    r = a.c.post("/v1/scaffold/publish", json={**PUB, "provider": "azure"})
    assert r.status_code == 422 and r.json()["error"] == "invalid_provider" and r.json()["field"] == "provider"
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "provider": ["bitbucket"]}).json()["error"] == "invalid_provider"
    link(a)
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "language": "cobol"}).json()["error"] == "language_not_supported"
    assert a.c.post("/v1/scaffold/publish", json={**PUB, "private": "yes"}).json()["error"] == "invalid_private"
    assert bw.bb.created == []


def test_publish_is_rate_limited(bw):
    a = person(bw)
    link(a)
    bw.bb.exists = {"bbuser/my-demo"}
    codes = [a.c.post("/v1/scaffold/publish", json=PUB).status_code for _ in range(7)]
    assert codes[:5] == [409] * 5 and codes[5:] == [429, 429]


def test_a_half_finished_publish_names_the_repository(bw):
    a = person(bw)
    link(a)
    orig = bw.bb.handle
    bw.svc.bitbucket_http = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(500, json={}) if req.url.path.endswith("/src") else orig(req)))
    r = a.c.post("/v1/scaffold/publish", json=PUB)
    assert r.status_code == 502 and r.json()["error"] == "publish_incomplete" and r.json()["repo"]["full_name"] == "bbuser/my-demo"
    assert "was created but the files could not be pushed" in r.json()["detail"]


# ---------------------------------------------------------------- the user's client is its own, narrow thing
def test_the_user_client_allowlist_force_ban_and_single_repository_writes():
    bb = L.BitbucketUser({"token": TOKEN, "exp": time.time() + 3000}, FakeBitbucket().client)
    for m, p in [("DELETE", "/repositories/a/b"), ("PUT", "/repositories/a/b"), ("GET", "/repositories/a/b/hooks"),
                 ("GET", "/repositories/a/b/pullrequests"), ("POST", "/repositories/a/b/pullrequests"), ("GET", "/users/x"),
                 ("POST", "/repositories/a/b/forks"), ("GET", "/repositories/a/../x"), ("POST", "/user/ssh-keys"),
                 ("POST", "/repositories/a/b/src/extra"), ("DELETE", "/repositories/a/b/src")]:
        with pytest.raises(PermissionError): bb.request(m, p)
    ok = [("message", "m"), ("branch", "main"), ("/a.txt", "x")]
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b/src", form=ok)         # none created yet
    bb.write_repo = "a/b"
    assert bb.request("POST", "/repositories/a/b/src", form=ok).status_code == 201
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/c/src", form=ok)         # another repository
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b/src", form=ok + [("files", "x")])      # deletions
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b/src", form=ok + [("parents", "x")])
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b/src", form=ok + [("README.md", "no slash")])
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b/src", form=None)
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b", json_body={"scm": "git", "force": True})
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b", json_body={"scm": "git", "name": "b", "fork_policy": "x"})
    with pytest.raises(PermissionError): bb.request("POST", "/repositories/a/b", json_body={"scm": "hg", "name": "b"})
    with pytest.raises(PermissionError): bb.request("GET", "/user", params={"force": "1"})
    assert TOKEN not in repr(bb)


def test_arachnes_own_guard_and_the_other_user_clients_are_untouched():
    from remediation.scm.guard import GitHubGuard, GuardViolation
    g = GitHubGuard("aadhi0612/vulnerabilities", dry_run=False)
    for m, p, b in [("POST", "/user/repos", {}), ("POST", "/orgs/x/repos", {}), ("GET", "/user", None), ("GET", "/user/repos", None)]:
        with pytest.raises(GuardViolation): g.authorize(m, p, b)


# ---------------------------------------------------------------- the page
def test_connect_page_bitbucket_flow_contract():
    from remediation.api import web_assets
    html = (web_assets.WEB / "app" / "index.html").read_text()
    for needle in ("Continue with Bitbucket", "arachne-bitbucket", "/auth/bitbucket/start?mode=", "/v1/scm/bitbucket/", "Enter a URL instead",
                   "Bitbucket sign-in is not configured yet", "Disconnect Bitbucket", "Create Bitbucket repository", "Create it on",
                   "Bitbucket Cloud only", "Bitbucket Server and Data Center are not supported yet", "Authorized apps", "Choose a workspace",
                   "Scanning and fixing private repositories is not supported yet",
                   "scanning and automatic fix jobs support public repositories only for now"):
        assert needle in html, needle
    assert "innerHTML" not in html and "alert(" not in html and "postMessage('*'" not in html
    assert "Continue with GitHub" in html and "Continue with GitLab" in html                     # the others stay


# ---------------------------------------------------------------- nothing secret leaves
def test_no_audit_record_or_log_carries_a_token(bw, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    seen = []
    real = bw.svc.storage.audit
    monkeypatch.setattr(bw.svc.storage, "audit", lambda *a, **k: (seen.append((a, k)), real(*a, **k))[1])
    a = person(bw)
    link(a)
    bw.svc.scm_net = probe_net(private_names=["bbuser/app-05"])
    a.c.post("/v1/scm/bitbucket/connect", json={"repos": ["bbuser/app-05", "bbuser/app-01"]})
    expire(bw, a.tenant, a.aid)
    a.c.get("/v1/scm/bitbucket/repos?workspace=bbuser")                       # refresh
    a.c.post("/v1/scaffold/publish", json=PUB)
    a.c.delete("/v1/scm/bitbucket")
    actions = [x[0][2] for x in seen]
    assert {"scm.bitbucket_link", "scm.connect", "scm.token_set", "scaffold.publish", "scm.bitbucket_unlink"} <= set(actions)
    blob = json.dumps(seen, default=str) + caplog.text
    for secret in (TOKEN, REFRESH, CLIENT_SECRET, BASIC, bw.bb.token, bw.bb.refresh):
        assert secret not in blob


def test_workspaces_accept_wrapped_rows_and_use_the_user_endpoint():
    """Bitbucket removed GET /workspaces: the caller's own list is /user/workspaces, whose rows may be wrapped."""
    from remediation import bitbucket_link as L
    assert any(p.match("/user/workspaces") for p in L._ALLOW["GET"]) and not any(p.match("/workspaces") for p in L._ALLOW["GET"])

    class FakeClient(L.BitbucketUser):
        def __init__(self): pass
        def request(self, method, route, **kw):
            import httpx
            assert route == "/user/workspaces"
            return httpx.Response(200, json={"values": [{"workspace": {"slug": "acme", "name": "Acme"}}, {"slug": "solo"}, {"workspace": {"slug": "a..b"}}]})
        def json(self, r): return r.json()
        def next_page(self, d, route): return None
    assert FakeClient().workspaces() == [{"slug": "acme", "name": "Acme"}, {"slug": "solo", "name": "solo"}]
