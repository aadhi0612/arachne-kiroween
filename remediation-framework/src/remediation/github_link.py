"""'Continue with GitHub': link a person's GitHub account (OAuth App web flow), list their repositories, connect them
in one click, and create a new repository from a generated scaffold.

The OAuth access token is the person's, not Arachne's. It is stored WRITE-ONLY in the secret store under
`remediation/tenants/<tenant>/scm/github-oauth-<hash of the account id>` (one per person per organisation), is read
only inside this module to call api.github.com, and never reaches a response, a log line, an audit record or a URL.

`GitHubUser` is the ONLY client that holds that token. It has its own strict endpoint allowlist and never sends a
force flag; it shares nothing with `scm.guard.GitHubGuard` (Arachne's own write token), whose allowlist is untouched.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass

import httpx

from . import connections as C
from . import obs
from .secrets import SecretNotFound, scm_secret_name

log = logging.getLogger("remediation.github_link")

API = "https://api.github.com"
AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
SCOPE = "repo read:user"
ID_SECRET, SECRET_SECRET = "github_oauth_client_id", "github_oauth_client_secret"
PLACEHOLDERS = frozenset({"", "not-configured", "unset", "changeme"})   # what terraform seeds until an operator sets them
MAX_CONNECT = 20
SEARCH_PAGES, SEARCH_PAGE_SIZE = 5, 100            # a search looks at the 500 most recently pushed repositories

_SEG = r"[A-Za-z0-9._-]{1,100}"
FULL_NAME = re.compile(rf"^(?!\.{{1,2}}/)({_SEG})/(?!\.{{1,2}}\Z)({_SEG})\Z")
REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_BRANCH = r"[A-Za-z0-9][A-Za-z0-9._/-]{0,100}"
# method -> allowed path shapes. Anything else raises before a request is made.
_ALLOW = {
    "GET": [r"/user", r"/user/repos", r"/user/orgs", rf"/repos/{_SEG}/{_SEG}", rf"/repos/{_SEG}/{_SEG}/git/ref/heads/{_BRANCH}",
            rf"/repos/{_SEG}/{_SEG}/git/commits/[0-9a-f]{{40}}"],
    "POST": [r"/user/repos", rf"/orgs/{_SEG}/repos", rf"/repos/{_SEG}/{_SEG}/git/trees", rf"/repos/{_SEG}/{_SEG}/git/commits"],
    "PATCH": [rf"/repos/{_SEG}/{_SEG}/git/refs/heads/{_BRANCH}"],
}
_ALLOW = {m: [re.compile(p + r"\Z") for p in ps] for m, ps in _ALLOW.items()}


class GitHubError(Exception):
    """A refusal with a stable code and a human message (never contains a token or a GitHub response body)."""
    def __init__(self, code: str, detail: str, status: int = 502, field: str | None = None, **extra):
        super().__init__(detail)
        self.code, self.detail, self.status, self.field, self.extra = code, detail, status, field, extra

    def body(self) -> dict:
        return {"error": self.code, "detail": self.detail, "field": self.field, **self.extra}


# ---------------------------------------------------------------- configuration (the OAuth App's id and secret)
@dataclass(frozen=True)
class OAuthConfig:
    client_id: str
    client_secret: str

    def __repr__(self): return "OAuthConfig(<redacted>)"


def _secret_names(env) -> tuple[str, str]:
    return (env.get("GITHUB_OAUTH_CLIENT_ID_SECRET_NAME", ID_SECRET),
            env.get("GITHUB_OAUTH_CLIENT_SECRET_SECRET_NAME", SECRET_SECRET))


def load_config(svc, env) -> OAuthConfig | None:
    """None when the feature is off: no secret provider, a missing secret, or the placeholder terraform seeds."""
    store = getattr(svc, "secrets", None)
    if store is None: return None
    ids, secret = _secret_names(env)
    try:
        cid, csec = str(store.get(ids)).strip(), str(store.get(secret)).strip()
    except SecretNotFound:
        return None
    except Exception as e:                         # a provider outage is "off", not an error page
        obs.log(log, logging.WARNING, "github oauth config unreadable", error=type(e).__name__)
        return None
    if cid.lower() in PLACEHOLDERS or csec.lower() in PLACEHOLDERS: return None
    if not re.fullmatch(r"[A-Za-z0-9._-]{4,100}", cid): return None
    return OAuthConfig(cid, csec)


# ---------------------------------------------------------------- the stored per-person token
def link_secret_name(tenant: str, account_id: str) -> str:
    """Per person and organisation. Both come from the session, never from request text; the account id is hashed so
    its charset can never matter."""
    return scm_secret_name(str(tenant), "github-oauth-" + hashlib.sha256(str(account_id).encode()).hexdigest()[:24])


def _writer(svc):
    if getattr(svc, "secret_store", None) is None:
        raise GitHubError("token_storage_unavailable", "Token storage is not configured on this server.", 503)
    return svc.secret_store


def save_link(svc, tenant: str, account_id: str, token: str, login: str) -> None:
    _writer(svc).put(link_secret_name(tenant, account_id), json.dumps({"token": token, "login": login}),
                     tags={"tenant": tenant, "purpose": "github-oauth"})


def read_link(svc, tenant: str, account_id: str) -> dict | None:
    store = getattr(svc, "secret_store", None)
    if store is None: return None
    try:
        d = json.loads(store.get(link_secret_name(tenant, account_id)))
    except SecretNotFound:
        return None
    except ValueError:
        return None
    return d if isinstance(d, dict) and isinstance(d.get("token"), str) and d["token"] else None


def drop_token_copies(svc, tenant: str, actor: str, token: str, provider: str = "github") -> int:
    """Delete every connection secret in this organisation that holds a copy of `token` (private repositories connected
    through GitHub sign-in) and mark those connections token-less. Only an exact match is touched."""
    store, n = getattr(svc, "secret_store", None), 0
    if store is None: return 0
    for p in svc.projects(tenant):
        b = svc.scm_block(p) or {}
        if not (b.get("token") and b.get("provider") == provider): continue
        name = scm_secret_name(tenant, str(p["id"]))
        try:
            if store.get(name) != token: continue
        except SecretNotFound:
            continue
        store.delete(name)
        svc.add_project(tenant, actor, p["name"], p["repo"], p.get("local_path"), p.get("params"),
                        scm_block={**b, "token": False}, provider=provider)
        svc.audit(tenant, actor, "scm.token_delete", str(p["id"]), {"provider": provider, "repo": p["repo"]})
        n += 1
    return n


def delete_link(svc, tenant: str, account_id: str) -> None:
    try: _writer(svc).delete(link_secret_name(tenant, account_id))
    except SecretNotFound: pass


# ---------------------------------------------------------------- the person's own GitHub client
class GitHubUser:
    """api.github.com as the person (their OAuth token). Allowlisted endpoints only; `force` is never sent."""

    def __init__(self, token: str, http: httpx.Client | None = None, sleep=time.sleep, base: str = API):
        self._token, self.http, self.sleep, self.base = token, http or httpx.Client(timeout=15, follow_redirects=False), sleep, base
        self.write_repo: str | None = None              # the one repository this client may write to (set on create)

    def __repr__(self): return "GitHubUser(<redacted>)"

    def request(self, method: str, path: str, *, params=None, json_body=None) -> httpx.Response:
        route = path.split("?")[0]
        if ".." in route or "//" in route or not any(r.match(route) for r in _ALLOW.get(method, [])):
            raise PermissionError(f"{method} {route} is not an allowed GitHub call")
        if json_body and json_body.get("force"): raise PermissionError("force updates are never allowed")
        if method == "PATCH" or (method == "POST" and route.startswith("/repos/")):
            m = re.match(r"/repos/([^/]+/[^/]+)/", route)
            if not m or m.group(1).lower() != (self.write_repo or "").lower():
                raise PermissionError("writes are only allowed to the repository created in this request")
        headers = {"authorization": f"Bearer {self._token}", "accept": "application/vnd.github+json",
                   "x-github-api-version": "2022-11-28", "user-agent": "arachne"}
        try:
            r = self.http.request(method, self.base + route, params=params, json=json_body, headers=headers)
        except httpx.HTTPError as e:
            obs.log(log, logging.WARNING, "github request failed", error=type(e).__name__)
            raise GitHubError("github_unreachable", "GitHub did not answer. Try again in a moment.", 502) from None
        if r.status_code == 401:
            raise GitHubError("github_reauth", "GitHub no longer accepts the saved sign-in. Choose Continue with GitHub again.", 409)
        if r.status_code in (403, 429) and (r.headers.get("x-ratelimit-remaining") == "0" or r.status_code == 429
                                              or "rate limit" in r.text.lower()):
            raise GitHubError("github_rate_limited", "GitHub is rate limiting this sign-in. Wait a minute and try again.", 429)
        return r

    def json(self, r: httpx.Response):
        try: return r.json()
        except ValueError: raise GitHubError("github_bad_response", "GitHub sent an unexpected answer.", 502) from None

    def user(self) -> dict:
        r = self.request("GET", "/user")
        if r.status_code != 200: raise GitHubError("github_error", f"GitHub refused the request ({r.status_code}).", 502)
        d = self.json(r)
        if not isinstance(d, dict) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", str(d.get("login", ""))):
            raise GitHubError("github_bad_response", "GitHub sent an unexpected answer.", 502)
        return d

    def orgs(self) -> list[str]:
        out = []
        for page in range(1, 4):
            r = self.request("GET", "/user/orgs", params={"per_page": 100, "page": page})
            if r.status_code != 200: break
            rows = self.json(r)
            out += [str(o["login"]) for o in rows if isinstance(o, dict) and re.fullmatch(r"[A-Za-z0-9-]{1,39}", str(o.get("login", "")))]
            if len(rows) < 100: break
        return out


def exchange_code(http, cfg: OAuthConfig, code: str, redirect_uri: str, verifier: str) -> str:
    """Server-side code -> access token. Raises GitHubError without ever echoing GitHub's body."""
    try:
        r = http.post(TOKEN_URL, data={"client_id": cfg.client_id, "client_secret": cfg.client_secret, "code": code,
                                       "redirect_uri": redirect_uri, "code_verifier": verifier},
                      headers={"accept": "application/json", "user-agent": "arachne"})
        d = r.json() if r.status_code == 200 else {}
    except Exception as e:
        obs.log(log, logging.WARNING, "github token exchange failed", error=type(e).__name__)
        raise GitHubError("token_exchange_failed", "token exchange failed", 400) from None
    tok = d.get("access_token") if isinstance(d, dict) else None
    if not isinstance(tok, str) or not 8 <= len(tok) <= 1024 or not tok.isascii() or any(c.isspace() for c in tok):
        raise GitHubError("token_exchange_failed", "token exchange refused", 400)
    return tok


def revoke_grant(http, cfg: OAuthConfig, token: str) -> bool:
    """Best effort: tell GitHub to revoke this token (DELETE /applications/{client_id}/token, app-authenticated)."""
    try:
        r = http.request("DELETE", f"{API}/applications/{cfg.client_id}/token", json={"access_token": token},
                         auth=(cfg.client_id, cfg.client_secret), headers={"accept": "application/vnd.github+json", "user-agent": "arachne"})
        return r.status_code in (204, 404)
    except Exception:
        return False


# ---------------------------------------------------------------- repositories
def _safe_repo(r) -> dict | None:
    if not isinstance(r, dict) or not isinstance(r.get("full_name"), str) or not FULL_NAME.match(r["full_name"]): return None
    owner = r.get("owner") if isinstance(r.get("owner"), dict) else {}
    s = lambda v, n=100: v[:n] if isinstance(v, str) else None
    return {"full_name": r["full_name"], "name": s(r.get("name")), "owner": s(owner.get("login")),
            "visibility": "private" if r.get("private") else "public", "language": s(r.get("language"), 40),
            "default_branch": s(r.get("default_branch"), 100), "pushed_at": s(r.get("pushed_at"), 40),
            "archived": bool(r.get("archived")), "fork": bool(r.get("fork"))}


def list_repos(gh: GitHubUser, q: str = "", page: int = 1, per_page: int = 30) -> dict:
    page, per_page = max(1, min(int(page), 100)), max(1, min(int(per_page), 100))
    base = {"sort": "pushed", "direction": "desc", "affiliation": "owner,collaborator,organization_member"}

    def fetch(pg, size):
        r = gh.request("GET", "/user/repos", params={**base, "per_page": size, "page": pg})
        if r.status_code != 200: raise GitHubError("github_error", f"GitHub refused the request ({r.status_code}).", 502)
        rows = gh.json(r)
        if not isinstance(rows, list): raise GitHubError("github_bad_response", "GitHub sent an unexpected answer.", 502)
        return [x for x in map(_safe_repo, rows) if x], 'rel="next"' in r.headers.get("link", "")

    q = (q or "").strip().lower()[:100]
    if not q:
        rows, more = fetch(page, per_page)
        return {"repos": rows, "page": page, "per_page": per_page, "has_more": more, "truncated": False}
    hits, more = [], False
    for pg in range(1, SEARCH_PAGES + 1):               # GitHub has no name filter on this list: filter the newest 500
        rows, more = fetch(pg, SEARCH_PAGE_SIZE)
        hits += [x for x in rows if q in x["full_name"].lower() or q in (x["language"] or "").lower()]
        if not more: break
    start = (page - 1) * per_page
    return {"repos": hits[start:start + per_page], "page": page, "per_page": per_page,
            "has_more": len(hits) > start + per_page, "truncated": more}


def connect_repos(svc, gh: GitHubUser, token: str, tenant: str, actor: str, account_id, names,
                  can_store_token: bool = True) -> list[dict]:
    """Normal connections through connections.connect (so everything downstream is unchanged). The repository is
    first read with the person's own token: they must be able to see it. A public one connects without a token
    (scan and fix); a private one stores the token as that connection's own secret (the code path requires one)."""
    from .metering.entitlements import Denied
    from .service import NotFound
    if not isinstance(names, list) or not names or len(names) > MAX_CONNECT:
        raise GitHubError("invalid_repos", f"Choose between 1 and {MAX_CONNECT} repositories.", 422, "repos")
    seen, out = set(), []
    for raw in names:
        name = raw.strip() if isinstance(raw, str) else ""
        if not FULL_NAME.match(name):
            out.append({"full_name": str(raw)[:60], "ok": False, "error": "invalid_repo", "detail": "That is not owner/repo."}); continue
        if name.lower() in seen: continue
        seen.add(name.lower())
        r = gh.request("GET", f"/repos/{name}")
        if r.status_code != 200:
            out.append({"full_name": name, "ok": False, "error": "not_found",
                        "detail": "Your GitHub sign-in cannot see this repository."}); continue
        meta = _safe_repo(gh.json(r))
        if meta is None:
            out.append({"full_name": name, "ok": False, "error": "github_bad_response", "detail": "GitHub sent an unexpected answer."}); continue
        if meta["visibility"] == "private" and not can_store_token:
            out.append({"full_name": name, "ok": False, "error": "insufficient_scope",
                        "detail": "Connecting a private repository needs an owner or admin role in this organisation."}); continue
        try:
            conn = C.connect(svc, tenant, actor, account_id, "github", meta["full_name"], token=token if meta["visibility"] == "private" else None)
            out.append({"full_name": meta["full_name"], "ok": True, "connection": conn})
        except C.ConnectError as e:
            out.append({"full_name": name, "ok": False, "error": e.code, "detail": e.detail})
        except Denied as e:
            out.append({"full_name": name, "ok": False, "error": "limit_reached", "detail": getattr(e.decision, "detail", None) or "Your plan's repository limit is reached."})
        except NotFound:
            out.append({"full_name": name, "ok": False, "error": "not_found", "detail": "Organisation not found."})
    return out


# ---------------------------------------------------------------- create a repository and push the scaffold
def check_repo_name(name) -> str:
    n = name if isinstance(name, str) else ""
    if not REPO_NAME.match(n) or n.endswith((".git", ".")) or ".." in n or n.lower() in ("-", "_"):
        raise GitHubError("invalid_repo_name", "Use 1 to 100 letters, digits, '.', '_' or '-', starting with a letter or "
                          "digit (no spaces, and not ending in .git).", 422, "repo_name")
    return n


def publish(gh: GitHubUser, files: dict[str, str], repo_name: str, private: bool, owner: str | None, message: str,
            description: str = "Created with Arachne") -> dict:
    """Create `owner/repo_name` (the person's own account or an organisation they belong to) and put every file in it
    as ONE commit on top of GitHub's initial commit: tree with inline contents, commit, then a fast-forward ref update
    (never forced). Fails clearly if the name is taken. Nothing is ever deleted."""
    name = check_repo_name(repo_name)
    me = gh.user()["login"]
    own = owner is None or owner == "" or owner.lower() == me.lower()
    if not own:
        if not isinstance(owner, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", owner) \
                or owner.lower() not in {o.lower() for o in gh.orgs()}:
            raise GitHubError("owner_not_allowed", "You can only create a repository in your own account or in an "
                              "organisation you belong to.", 403, "owner")
    body = {"name": name, "private": bool(private), "auto_init": True, "description": description[:200]}
    r = gh.request("POST", "/user/repos" if own else f"/orgs/{owner}/repos", json_body=body)
    if r.status_code == 422:
        text = r.text.lower()
        if "already exists" in text:
            raise GitHubError("name_exists", f"A repository named {name} already exists there. Choose another name; "
                              "nothing was created or changed.", 409, "repo_name")
        raise GitHubError("invalid_repo_name", "GitHub did not accept that repository name.", 422, "repo_name")
    if r.status_code in (403, 404):
        raise GitHubError("github_forbidden", "GitHub did not allow creating a repository there. For an organisation, an "
                          "owner may need to approve the Arachne OAuth App first.", 403)
    if r.status_code != 201:
        raise GitHubError("github_error", f"GitHub refused to create the repository ({r.status_code}).", 502)
    made = gh.json(r)
    full = made.get("full_name") if isinstance(made, dict) else None
    if not isinstance(full, str) or not FULL_NAME.match(full):
        raise GitHubError("github_bad_response", "GitHub sent an unexpected answer.", 502)
    branch = made.get("default_branch") if re.fullmatch(_BRANCH, str(made.get("default_branch") or "")) else "main"
    gh.write_repo = full
    repo_out = {"full_name": full, "html_url": f"https://github.com/{full}", "visibility": "private" if private else "public",
                "default_branch": branch}

    def partial(why: str):
        return GitHubError("publish_incomplete", f"The repository {full} was created but the files could not be pushed ({why}). "
                           "Open it on GitHub to add them, or delete it there and try again.", 502, repo=repo_out)
    try:
        head = None
        for attempt in range(4):                       # GitHub creates the initial commit a moment after the repository
            r = gh.request("GET", f"/repos/{full}/git/ref/heads/{branch}")
            if r.status_code == 200: head = gh.json(r); break
            gh.sleep(0.6 * (attempt + 1))
        sha = ((head or {}).get("object") or {}).get("sha")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha): raise partial("its first commit was not ready")
        r = gh.request("GET", f"/repos/{full}/git/commits/{sha}")
        base_tree = ((gh.json(r) if r.status_code == 200 else {}).get("tree") or {}).get("sha")
        if not isinstance(base_tree, str): raise partial("its first commit could not be read")
        tree = [{"path": p, "mode": "100644", "type": "blob", "content": c} for p, c in sorted(files.items())]
        r = gh.request("POST", f"/repos/{full}/git/trees", json_body={"base_tree": base_tree, "tree": tree})
        t = gh.json(r).get("sha") if r.status_code == 201 else None
        if not isinstance(t, str): raise partial("the file tree was refused")
        r = gh.request("POST", f"/repos/{full}/git/commits", json_body={"message": message, "tree": t, "parents": [sha]})
        c = gh.json(r).get("sha") if r.status_code == 201 else None
        if not isinstance(c, str): raise partial("the commit was refused")
        r = gh.request("PATCH", f"/repos/{full}/git/refs/heads/{branch}", json_body={"sha": c, "force": False})
        if r.status_code != 200: raise partial("the branch update was refused")
    except GitHubError as e:
        if e.code == "publish_incomplete": raise
        raise partial(e.code.replace("_", " ")) from None
    repo_out["commit"] = c
    return {"repo": repo_out, "files": len(files)}
