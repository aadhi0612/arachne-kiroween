"""'Continue with GitLab': link a person's gitlab.com account (OAuth 2.0 authorization code + PKCE), list their projects,
connect them in one click, and create a new project from a generated scaffold. Mirrors github_link.py.

gitlab.com only: the host is fixed. A self-hosted GitLab would need its own OAuth application, so it stays on the manual
connection form.

The OAuth token pair is the person's, not Arachne's. GitLab access tokens expire after 2 hours, so the pair
{token, refresh, exp} is stored WRITE-ONLY in the secret store under
`remediation/tenants/<tenant>/scm/gitlab-oauth-<hash of the account id>` (one per person per organisation) and refreshed
transparently before an API call (the new pair is written back to the same secret; refresh tokens are single use). It is
read only inside this module to call gitlab.com and never reaches a response, a log line, an audit record or a URL. If GitLab
refuses the refresh the link is marked `expired` (the status route and UI say "reconnect"); nothing crashes.

`GitLabUser` is the ONLY client that holds the token. It has its own strict endpoint allowlist and never sends a force flag;
it shares nothing with `scm.gitlab.GitLabAdapter` (the connection adapter) or Arachne's own credentials.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from urllib.parse import quote

import httpx

from . import connections as C
from . import obs
from .github_link import PLACEHOLDERS, GitHubError, OAuthConfig
from .github_link import check_repo_name as _check_name
from .secrets import SecretNotFound, scm_secret_name

log = logging.getLogger("remediation.gitlab_link")

HOST = "gitlab.com"
API = f"https://{HOST}/api/v4"
AUTHORIZE_URL = f"https://{HOST}/oauth/authorize"
TOKEN_URL = f"https://{HOST}/oauth/token"
REVOKE_URL = f"https://{HOST}/oauth/revoke"
SCOPE = "api read_user"
ID_SECRET, SECRET_SECRET = "gitlab_oauth_client_id", "gitlab_oauth_client_secret"
MAX_CONNECT = 20
REFRESH_MARGIN = 90                               # refresh when fewer than this many seconds remain
_SEG = r"[A-Za-z0-9._-]{1,100}"
_BRANCH = r"[A-Za-z0-9._%-]{1,200}"                # a URL-encoded branch name
_PROJ = rf"(?:\d{{1,12}}|{_SEG}(?:%2[Ff]{_SEG}){{1,7}})"      # numeric id, or a URL-encoded group/.../project path
_ALLOW = {
    "GET": [r"/user", r"/projects", r"/namespaces", rf"/projects/{_PROJ}", rf"/projects/\d{{1,12}}/repository/branches/{_BRANCH}"],
    "POST": [r"/projects", r"/projects/\d{1,12}/repository/commits"],
}
_ALLOW = {m: [re.compile(p + r"\Z") for p in ps] for m, ps in _ALLOW.items()}
_CREATE_KEYS = {"name", "path", "visibility", "initialize_with_readme", "description", "namespace_id"}
_COMMIT_KEYS = {"branch", "commit_message", "actions"}
_REFRESH_LOCK = threading.Lock()


class GitLabError(GitHubError):
    """A refusal with a stable code and a human message (never contains a token or a GitLab response body). Same shape as
    GitHubError so the routes answer `{error, detail, field}` the same way."""


def check_repo_name(name) -> str:
    """GitHub's strict name rule (it is a subset of what GitLab accepts), as a GitLabError."""
    try: return _check_name(name)
    except GitHubError as e: raise GitLabError(e.code, e.detail.replace("repository", "project"), e.status, e.field) from None


def valid_path(name) -> bool:
    """group/project or group/subgroup/.../project (2 to 8 segments)."""
    if not isinstance(name, str): return False
    segs = name.split("/")
    return 2 <= len(segs) <= 8 and all(re.fullmatch(_SEG, s) and s not in (".", "..") for s in segs)


# ---------------------------------------------------------------- configuration (the OAuth application's id and secret)
def _secret_names(env) -> tuple[str, str]:
    return (env.get("GITLAB_OAUTH_CLIENT_ID_SECRET_NAME", ID_SECRET),
            env.get("GITLAB_OAUTH_CLIENT_SECRET_SECRET_NAME", SECRET_SECRET))


def load_config(svc, env) -> OAuthConfig | None:
    """None when the feature is off: no secret provider, a missing secret, or the placeholder terraform seeds."""
    store = getattr(svc, "secrets", None)
    if store is None: return None
    ids, secret = _secret_names(env)
    try:
        cid, csec = str(store.get(ids)).strip(), str(store.get(secret)).strip()
    except SecretNotFound:
        return None
    except Exception as e:
        obs.log(log, logging.WARNING, "gitlab oauth config unreadable", error=type(e).__name__)
        return None
    if cid.lower() in PLACEHOLDERS or csec.lower() in PLACEHOLDERS: return None
    if not re.fullmatch(r"[A-Za-z0-9._-]{4,100}", cid): return None
    return OAuthConfig(cid, csec)


# ---------------------------------------------------------------- the stored per-person token pair
def link_secret_name(tenant: str, account_id: str) -> str:
    """Per person and organisation, both from the session; the account id is hashed so its charset never matters."""
    return scm_secret_name(str(tenant), "gitlab-oauth-" + hashlib.sha256(str(account_id).encode()).hexdigest()[:24])


def _writer(svc):
    if getattr(svc, "secret_store", None) is None:
        raise GitLabError("token_storage_unavailable", "Token storage is not configured on this server.", 503)
    return svc.secret_store


def save_link(svc, tenant: str, account_id: str, link: dict) -> None:
    _writer(svc).put(link_secret_name(tenant, account_id), json.dumps(link), tags={"tenant": tenant, "purpose": "gitlab-oauth"})


def read_link(svc, tenant: str, account_id: str) -> dict | None:
    store = getattr(svc, "secret_store", None)
    if store is None: return None
    try:
        d = json.loads(store.get(link_secret_name(tenant, account_id)))
    except (SecretNotFound, ValueError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("token"), str) and d["token"] else None


def delete_link(svc, tenant: str, account_id: str) -> None:
    try: _writer(svc).delete(link_secret_name(tenant, account_id))
    except SecretNotFound: pass


def rotate_token_copies(svc, tenant: str, old: str, new: str) -> int:
    """A private project connected through GitLab sign-in holds its own copy of the access token; when the token is
    refreshed, replace every exact copy of the old one so those connections keep working."""
    store, n = getattr(svc, "secret_store", None), 0
    if store is None: return 0
    for p in svc.projects(tenant):
        b = svc.scm_block(p) or {}
        if not (b.get("token") and b.get("provider") == "gitlab"): continue
        name = scm_secret_name(tenant, str(p["id"]))
        try:
            if store.get(name) != old: continue
        except SecretNotFound:
            continue
        store.put(name, new, tags={"tenant": tenant, "purpose": "scm"})
        n += 1
    return n


def _token_ok(tok) -> bool:
    return isinstance(tok, str) and 8 <= len(tok) <= 1024 and tok.isascii() and not any(c.isspace() for c in tok)


def link_from_token(d, login: str, now: float) -> dict:
    """The stored shape from GitLab's token response; raises GitLabError when it is not a usable pair."""
    tok = d.get("access_token") if isinstance(d, dict) else None
    ref = d.get("refresh_token") if isinstance(d, dict) else None
    if not _token_ok(tok): raise GitLabError("token_exchange_failed", "token exchange refused", 400)
    ttl = d.get("expires_in")
    ttl = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) and 60 <= ttl <= 86400 * 30 else 7200
    return {"token": tok, "refresh": ref if _token_ok(ref) else "", "exp": now + ttl, "login": login, "expired": False}


# ---------------------------------------------------------------- the person's own GitLab client
class GitLabUser:
    """gitlab.com as the person (their OAuth token). Allowlisted endpoints only; `force` is never sent. Refreshes the
    access token (2 hour life) before a call when it is about to expire, and once more if GitLab answers 401."""

    def __init__(self, link: dict, http: httpx.Client | None = None, *, cfg: OAuthConfig | None = None, redirect_uri: str = "",
                 save=None, reload=None, on_rotate=None, clock=time.time, sleep=time.sleep, base: str = API):
        self.link, self.cfg, self.redirect_uri = dict(link), cfg, redirect_uri
        self.save, self.reload, self.on_rotate, self.clock, self.sleep, self.base = save, reload, on_rotate, clock, sleep, base
        self.http = http or httpx.Client(timeout=15, follow_redirects=False)
        self.write_project: str | None = None            # the one numeric project id this client may write to (set on create)

    def __repr__(self): return "GitLabUser(<redacted>)"

    @property
    def token(self) -> str: return self.link["token"]

    # -- token lifecycle
    def _mark_expired(self):
        self.link = {**self.link, "expired": True, "refresh": ""}
        if self.save:
            try: self.save(self.link)
            except Exception as e: obs.log(log, logging.WARNING, "gitlab link save failed", error=type(e).__name__)

    def _reauth(self) -> GitLabError:
        return GitLabError("gitlab_reauth", "GitLab no longer accepts the saved sign-in. Choose Continue with GitLab again.", 409)

    def _fresh(self):
        if self.link.get("expired"): raise self._reauth()
        exp = self.link.get("exp")
        if isinstance(exp, (int, float)) and exp - self.clock() < REFRESH_MARGIN: self._refresh()

    def _refresh(self):
        with _REFRESH_LOCK:
            latest = self.reload() if self.reload else None
            if latest and latest.get("expired"):
                self.link = latest; raise self._reauth()
            if latest and latest.get("token") and latest["token"] != self.link["token"]:          # another request rotated it
                self.link = latest
                if latest.get("exp", 0) - self.clock() >= REFRESH_MARGIN: return
            ref = self.link.get("refresh")
            if not ref or self.cfg is None:
                self._mark_expired(); raise self._reauth()
            try:
                r = self.http.post(TOKEN_URL, data={"client_id": self.cfg.client_id, "client_secret": self.cfg.client_secret,
                                                    "refresh_token": ref, "grant_type": "refresh_token",
                                                    "redirect_uri": self.redirect_uri},
                                   headers={"accept": "application/json", "user-agent": "arachne"})
            except httpx.HTTPError as e:
                obs.log(log, logging.WARNING, "gitlab token refresh failed", error=type(e).__name__)
                raise GitLabError("gitlab_unreachable", "GitLab did not answer. Try again in a moment.", 502) from None
            if r.status_code >= 500 or r.status_code == 429:                  # transient: keep the link, try again later
                raise GitLabError("gitlab_unreachable", "GitLab did not answer. Try again in a moment.", 502)
            try:
                new = link_from_token(r.json() if r.status_code == 200 else None, self.link.get("login", ""), self.clock())
            except (GitLabError, ValueError):
                obs.log(log, logging.INFO, "gitlab token refresh refused", status=r.status_code)
                latest = self.reload() if self.reload else None          # another instance may have used the single-use token
                if latest and not latest.get("expired") and latest.get("token") and latest["token"] != self.link["token"]:
                    self.link = latest; return
                self._mark_expired(); raise self._reauth() from None
            old = self.link["token"]
            self.link = new
            if self.save: self.save(new)
            if self.on_rotate:
                try: self.on_rotate(old, new["token"])
                except Exception as e: obs.log(log, logging.WARNING, "gitlab token copy rotation failed", error=type(e).__name__)

    # -- requests
    def _send(self, method, route, params, json_body):
        headers = {"authorization": f"Bearer {self.link['token']}", "accept": "application/json", "user-agent": "arachne"}
        try:
            return self.http.request(method, self.base + route, params=params, json=json_body, headers=headers)
        except httpx.HTTPError as e:
            obs.log(log, logging.WARNING, "gitlab request failed", error=type(e).__name__)
            raise GitLabError("gitlab_unreachable", "GitLab did not answer. Try again in a moment.", 502) from None

    def request(self, method: str, path: str, *, params=None, json_body=None) -> httpx.Response:
        route = path.split("?")[0]
        if ".." in route or "//" in route or not any(r.match(route) for r in _ALLOW.get(method, [])):
            raise PermissionError(f"{method} {route} is not an allowed GitLab call")
        if json_body is not None:
            if json_body.get("force"): raise PermissionError("force updates are never allowed")
            if route == "/projects" and set(json_body) - _CREATE_KEYS: raise PermissionError("unexpected project field")
            if route.endswith("/repository/commits"):
                acts = json_body.get("actions")
                if set(json_body) - _COMMIT_KEYS or not isinstance(acts, list) or any(
                        not isinstance(a, dict) or set(a) - {"action", "file_path", "content"} or a.get("action") not in ("create", "update")
                        for a in acts):
                    raise PermissionError("only create/update file actions are allowed")
        if method == "POST" and route != "/projects":
            m = re.match(r"/projects/(\d+)/", route)
            if not m or m.group(1) != (self.write_project or ""):
                raise PermissionError("writes are only allowed to the project created in this request")
        self._fresh()
        r = self._send(method, route, params, json_body)
        if r.status_code == 401:                         # revoked or expired early: one refresh, one retry
            self._refresh()
            r = self._send(method, route, params, json_body)
            if r.status_code == 401:
                self._mark_expired(); raise self._reauth()
        if r.status_code == 429:
            raise GitLabError("gitlab_rate_limited", "GitLab is rate limiting this sign-in. Wait a minute and try again.", 429)
        return r

    def json(self, r: httpx.Response):
        try: return r.json()
        except ValueError: raise GitLabError("gitlab_bad_response", "GitLab sent an unexpected answer.", 502) from None

    def user(self) -> dict:
        r = self.request("GET", "/user")
        if r.status_code != 200: raise GitLabError("gitlab_error", f"GitLab refused the request ({r.status_code}).", 502)
        d = self.json(r)
        if not isinstance(d, dict) or not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", str(d.get("username", ""))):
            raise GitLabError("gitlab_bad_response", "GitLab sent an unexpected answer.", 502)
        return d

    def namespaces(self) -> list[dict]:
        """The person's own namespace and the groups they belong to: [{id, kind: user|group, full_path}]."""
        out = []
        for page in range(1, 4):
            r = self.request("GET", "/namespaces", params={"per_page": 100, "page": page})
            if r.status_code != 200: break
            rows = self.json(r)
            if not isinstance(rows, list): break
            out += [{"id": n["id"], "kind": n["kind"], "full_path": n["full_path"]} for n in rows
                    if isinstance(n, dict) and isinstance(n.get("id"), int) and n.get("kind") in ("user", "group")
                    and isinstance(n.get("full_path"), str) and valid_ns(n["full_path"])]
            if len(rows) < 100: break
        return out


def valid_ns(path: str) -> bool:
    segs = path.split("/")
    return 1 <= len(segs) <= 8 and all(re.fullmatch(_SEG, s) and s not in (".", "..") for s in segs)


def exchange_code(http, cfg: OAuthConfig, code: str, redirect_uri: str, verifier: str, now: float | None = None) -> dict:
    """Server-side code -> token pair. Raises GitLabError without ever echoing GitLab's body."""
    try:
        r = http.post(TOKEN_URL, data={"client_id": cfg.client_id, "client_secret": cfg.client_secret, "code": code,
                                       "grant_type": "authorization_code", "redirect_uri": redirect_uri, "code_verifier": verifier},
                      headers={"accept": "application/json", "user-agent": "arachne"})
        d = r.json() if r.status_code == 200 else {}
    except Exception as e:
        obs.log(log, logging.WARNING, "gitlab token exchange failed", error=type(e).__name__)
        raise GitLabError("token_exchange_failed", "token exchange failed", 400) from None
    return link_from_token(d, "", time.time() if now is None else now)


def revoke_grant(http, cfg: OAuthConfig, link: dict) -> bool:
    """Best effort: POST /oauth/revoke (client id and secret in the form) for the access token, then the refresh token.
    True when GitLab accepted the access-token revocation."""
    ok = False
    for key in ("token", "refresh"):
        tok = link.get(key)
        if not tok: continue
        try:
            r = http.post(REVOKE_URL, data={"client_id": cfg.client_id, "client_secret": cfg.client_secret, "token": tok},
                          headers={"accept": "application/json", "user-agent": "arachne"})
            if key == "token": ok = r.status_code == 200
        except Exception:
            pass
    return ok


# ---------------------------------------------------------------- projects
def _safe_project(r) -> dict | None:
    if not isinstance(r, dict) or not valid_path(r.get("path_with_namespace")): return None
    ns = r.get("namespace") if isinstance(r.get("namespace"), dict) else {}
    s = lambda v, n=100: v[:n] if isinstance(v, str) else None
    pid = r.get("id")
    return {"id": pid if isinstance(pid, int) and not isinstance(pid, bool) else None, "full_name": r["path_with_namespace"],
            "name": s(r.get("name")), "owner": s(ns.get("full_path")) or r["path_with_namespace"].split("/")[0],
            "visibility": "public" if r.get("visibility") == "public" else "private",     # internal is not anonymously readable
            "default_branch": s(r.get("default_branch")), "pushed_at": s(r.get("last_activity_at"), 40),
            "archived": bool(r.get("archived")), "fork": isinstance(r.get("forked_from_project"), dict)}


def list_repos(gl: GitLabUser, q: str = "", page: int = 1, per_page: int = 30) -> dict:
    page, per_page = max(1, min(int(page), 1000)), max(1, min(int(per_page), 100))
    params = {"membership": "true", "order_by": "last_activity_at", "sort": "desc", "per_page": per_page, "page": page}
    q = (q or "").strip()[:100]
    if q: params.update({"search": q, "search_namespaces": "true"})          # GitLab filters by name server-side
    r = gl.request("GET", "/projects", params=params)
    if r.status_code != 200: raise GitLabError("gitlab_error", f"GitLab refused the request ({r.status_code}).", 502)
    rows = gl.json(r)
    if not isinstance(rows, list): raise GitLabError("gitlab_bad_response", "GitLab sent an unexpected answer.", 502)
    more = bool(r.headers.get("x-next-page", "").strip())
    return {"repos": [x for x in map(_safe_project, rows) if x], "page": page, "per_page": per_page, "has_more": more, "truncated": False}


def connect_repos(svc, gl: GitLabUser, tenant: str, actor: str, account_id, names, can_store_token: bool = True) -> list[dict]:
    """Normal connections through connections.connect (so everything downstream is unchanged). The project is first read
    with the person's own token: they must be able to see it. A public one connects without a token (scan and fix); a
    private (or internal) one stores the current access token as that connection's own secret."""
    from .metering.entitlements import Denied
    from .service import NotFound
    if not isinstance(names, list) or not names or len(names) > MAX_CONNECT:
        raise GitLabError("invalid_repos", f"Choose between 1 and {MAX_CONNECT} projects.", 422, "repos")
    seen, out = set(), []
    for raw in names:
        name = raw.strip() if isinstance(raw, str) else ""
        if not valid_path(name):
            out.append({"full_name": str(raw)[:60], "ok": False, "error": "invalid_repo", "detail": "That is not group/project."}); continue
        if name.lower() in seen: continue
        seen.add(name.lower())
        r = gl.request("GET", f"/projects/{quote(name, safe='')}")
        if r.status_code != 200:
            out.append({"full_name": name, "ok": False, "error": "not_found",
                        "detail": "Your GitLab sign-in cannot see this project."}); continue
        meta = _safe_project(gl.json(r))
        if meta is None:
            out.append({"full_name": name, "ok": False, "error": "gitlab_bad_response", "detail": "GitLab sent an unexpected answer."}); continue
        if meta["visibility"] == "private" and not can_store_token:
            out.append({"full_name": name, "ok": False, "error": "insufficient_scope",
                        "detail": "Connecting a private project needs an owner or admin role in this organisation."}); continue
        try:
            conn = C.connect(svc, tenant, actor, account_id, "gitlab", meta["full_name"],
                             token=gl.token if meta["visibility"] == "private" else None)
            out.append({"full_name": meta["full_name"], "ok": True, "connection": conn})
        except C.ConnectError as e:
            out.append({"full_name": name, "ok": False, "error": e.code, "detail": e.detail})
        except Denied as e:
            out.append({"full_name": name, "ok": False, "error": "limit_reached", "detail": getattr(e.decision, "detail", None) or "Your plan's repository limit is reached."})
        except NotFound:
            out.append({"full_name": name, "ok": False, "error": "not_found", "detail": "Organisation not found."})
    return out


# ---------------------------------------------------------------- create a project and push the scaffold
def publish(gl: GitLabUser, files: dict[str, str], repo_name: str, private: bool, owner: str | None, message: str,
            description: str = "Created with Arachne") -> dict:
    """Create `owner/repo_name` (the person's own namespace or a group they belong to) with GitLab's initial README commit,
    then put every file in it as ONE commit through the commits API (never forced; the README is updated, the rest are
    created). Fails clearly if the name is taken. Nothing is ever deleted."""
    name = check_repo_name(repo_name)
    me = gl.user()["username"]
    own = owner is None or owner == "" or (isinstance(owner, str) and owner.lower() == me.lower())
    body = {"name": name, "path": name, "visibility": "private" if private else "public", "initialize_with_readme": True,
            "description": description[:200]}
    if not own:
        if not isinstance(owner, str) or not valid_ns(owner):
            raise GitLabError("owner_not_allowed", "You can only create a project in your own namespace or in a group you "
                              "belong to.", 403, "owner")
        hit = next((n for n in gl.namespaces() if n["kind"] == "group" and n["full_path"].lower() == owner.lower()), None)
        if hit is None:
            raise GitLabError("owner_not_allowed", "You can only create a project in your own namespace or in a group you "
                              "belong to.", 403, "owner")
        body["namespace_id"] = hit["id"]
    r = gl.request("POST", "/projects", json_body=body)
    if r.status_code == 400:
        if "already been taken" in r.text.lower():
            raise GitLabError("name_exists", f"A project named {name} already exists there. Choose another name; "
                              "nothing was created or changed.", 409, "repo_name")
        raise GitLabError("invalid_repo_name", "GitLab did not accept that project name.", 422, "repo_name")
    if r.status_code in (403, 404):
        raise GitLabError("gitlab_forbidden", "GitLab did not allow creating a project there. For a group, you need "
                          "permission to create projects in it.", 403)
    if r.status_code != 201:
        raise GitLabError("gitlab_error", f"GitLab refused to create the project ({r.status_code}).", 502)
    made = gl.json(r)
    pid = made.get("id") if isinstance(made, dict) else None
    full, web = (made.get("path_with_namespace"), made.get("web_url")) if isinstance(made, dict) else (None, None)
    if not isinstance(pid, int) or isinstance(pid, bool) or not valid_path(full) or not isinstance(web, str) \
            or not web.startswith(f"https://{HOST}/"):
        raise GitLabError("gitlab_bad_response", "GitLab sent an unexpected answer.", 502)
    db = made.get("default_branch")
    branch = db if isinstance(db, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", db) else "main"
    gl.write_project = str(pid)
    repo_out = {"full_name": full, "html_url": web, "visibility": "private" if private else "public", "default_branch": branch}

    def partial(why: str):
        return GitLabError("publish_incomplete", f"The project {full} was created but the files could not be pushed ({why}). "
                           "Open it on GitLab to add them, or delete it there and try again.", 502, repo=repo_out)
    try:
        ready = False
        for attempt in range(4):                       # the initial README commit can land a moment after the project
            r = gl.request("GET", f"/projects/{pid}/repository/branches/{quote(branch, safe='')}")
            if r.status_code == 200: ready = True; break
            gl.sleep(0.6 * (attempt + 1))
        if not ready: raise partial("its first commit was not ready")
        actions = [{"action": "update" if p == "README.md" else "create", "file_path": p, "content": c}
                   for p, c in sorted(files.items())]
        r = gl.request("POST", f"/projects/{pid}/repository/commits",
                       json_body={"branch": branch, "commit_message": message, "actions": actions})
        c = gl.json(r).get("id") if r.status_code == 201 else None
        if not isinstance(c, str) or not re.fullmatch(r"[0-9a-f]{7,64}", c): raise partial("the commit was refused")
    except GitLabError as e:
        if e.code == "publish_incomplete": raise
        raise partial(e.code.replace("_", " ")) from None
    repo_out["commit"] = c
    return {"repo": repo_out, "files": len(files)}
