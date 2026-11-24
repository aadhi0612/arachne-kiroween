"""'Continue with Bitbucket': link a person's Bitbucket Cloud account (OAuth 2.0 authorization code), list their
repositories, connect them in one click, and create a new repository from a generated scaffold. Mirrors gitlab_link.py.

Bitbucket Cloud (bitbucket.org) only: the host is fixed. Bitbucket Server / Data Center is a different product with its own
OAuth, and the manual connection form is pinned to bitbucket.org too, so it is not supported yet.

The OAuth token pair is the person's, not Arachne's. Access tokens last 2 hours, so the pair {token, refresh, exp} is stored
WRITE-ONLY in the secret store under `remediation/tenants/<tenant>/scm/bitbucket-oauth-<hash of the account id>` and refreshed
transparently before an API call (see oauth_tokens.ExpiringLinkClient). It is read only inside this module to call
api.bitbucket.org and never reaches a response, a log line, an audit record or a URL. If Bitbucket refuses the refresh the
link is marked `expired` ("reconnect"). The consumer's scopes are fixed in Bitbucket, so no `scope` is ever sent, and no
PKCE parameters are sent (Bitbucket's documented flow is state-protected authorization code with client authentication).

`BitbucketUser` is the ONLY client that holds the token. It has its own strict endpoint allowlist and never sends a force
flag or a file deletion; it shares nothing with `scm.bitbucket.BitbucketAdapter` (the connection adapter) or Arachne's own
credentials. Bitbucket has no documented token-revocation endpoint, so disconnecting only deletes what Arachne stores.
"""
from __future__ import annotations

import logging
import re
import time
from urllib.parse import parse_qsl, quote, urlsplit

import httpx

from . import connections as C
from . import oauth_tokens as T
from . import obs
from .github_link import FULL_NAME, GitHubError, OAuthConfig
from .github_link import check_repo_name as _check_name

log = logging.getLogger("remediation.bitbucket_link")

HOST = "bitbucket.org"
API_HOST = "api.bitbucket.org"
API = f"https://{API_HOST}/2.0"
AUTHORIZE_URL = f"https://{HOST}/site/oauth2/authorize"
TOKEN_URL = f"https://{HOST}/site/oauth2/access_token"
ID_SECRET, SECRET_SECRET = "bitbucket_oauth_client_id", "bitbucket_oauth_client_secret"
MAX_CONNECT = 20
MAX_PAGES = 5                                     # workspaces are followed through `next` at most this many pages
_SEG = r"[A-Za-z0-9._-]{1,100}"
_ALLOW = {
    "GET": [r"/user", r"/user/workspaces", rf"/repositories/{_SEG}", rf"/repositories/{_SEG}/{_SEG}"],
    "POST": [rf"/repositories/{_SEG}/{_SEG}", rf"/repositories/{_SEG}/{_SEG}/src"],
}
_ALLOW = {m: [re.compile(p + r"\Z") for p in ps] for m, ps in _ALLOW.items()}
_CREATE_KEYS = {"scm", "is_private", "name", "description"}
_SRC_FIXED = {"message", "branch"}                # every other form field of /src is a file path (starting with "/")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}\Z")


class BitbucketError(GitHubError):
    """A refusal with a stable code and a human message (never contains a token or a Bitbucket response body). Same shape as
    GitHubError so the routes answer `{error, detail, field}` the same way."""


def check_repo_name(name) -> str:
    """GitHub's strict name rule, as a BitbucketError, plus what a Bitbucket slug (the lower-cased name) can hold."""
    try: n = _check_name(name)
    except GitHubError as e: raise BitbucketError(e.code, e.detail, e.status, e.field) from None
    if not _SLUG.match(n.lower()):
        raise BitbucketError("invalid_repo_name", "A Bitbucket repository name can only use letters, numbers, hyphens and "
                             "underscores.", 422, "repo_name")
    return n


def valid_full_name(name) -> bool:
    return isinstance(name, str) and bool(FULL_NAME.match(name))


_WS = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?\Z")


def valid_workspace(ws) -> bool:
    """A workspace slug: letters, digits, '.', '_' and '-', starting and ending with a letter or digit, never '..'."""
    return isinstance(ws, str) and bool(_WS.match(ws)) and ".." not in ws


# ---------------------------------------------------------------- configuration (the OAuth consumer's key and secret)
def load_config(svc, env) -> OAuthConfig | None:
    """None when the feature is off: no secret provider, a missing secret, or the placeholder terraform seeds."""
    return T.load_config(svc, env, "bitbucket", ID_SECRET, SECRET_SECRET)


# ---------------------------------------------------------------- the stored per-person token pair
def link_secret_name(tenant: str, account_id: str) -> str:
    return T.link_secret_name("bitbucket", tenant, account_id)


_UNAVAILABLE = lambda: BitbucketError("token_storage_unavailable", "Token storage is not configured on this server.", 503)


def save_link(svc, tenant: str, account_id: str, link: dict) -> None:
    T.save_link(svc, "bitbucket", tenant, account_id, link, _UNAVAILABLE())


def read_link(svc, tenant: str, account_id: str) -> dict | None:
    return T.read_link(svc, "bitbucket", tenant, account_id)


def delete_link(svc, tenant: str, account_id: str) -> None:
    T.delete_link(svc, "bitbucket", tenant, account_id, _UNAVAILABLE())


def rotate_token_copies(svc, tenant: str, old: str, new: str) -> int:
    """Replace every connection's exact copy of the old access token (see oauth_tokens)."""
    return T.rotate_token_copies(svc, "bitbucket", tenant, old, new)


def link_from_token(d, login: str, now: float, keep_refresh: str = "") -> dict:
    """The stored shape from Bitbucket's token response; raises BitbucketError when it is not a usable pair. A response
    without a (new) refresh token keeps the one we already had."""
    tok = d.get("access_token") if isinstance(d, dict) else None
    ref = d.get("refresh_token") if isinstance(d, dict) else None
    if not T.token_ok(tok):
        # reason codes only, never the values: which part of the response was unusable
        obs.log(log, logging.WARNING, "bitbucket token pair refused", is_dict=isinstance(d, dict),
                has_access=isinstance(tok, str), access_len=len(tok) if isinstance(tok, str) else 0,
                has_refresh=isinstance(ref, str), keys=sorted(d)[:8] if isinstance(d, dict) else [])
        raise BitbucketError("token_exchange_failed", "token exchange refused", 400)
    ttl = d.get("expires_in")
    ttl = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) and 60 <= ttl <= 86400 * 30 else 7200
    return {"token": tok, "refresh": ref if T.token_ok(ref) else keep_refresh, "exp": now + ttl, "login": login, "expired": False}


# ---------------------------------------------------------------- the person's own Bitbucket client
class BitbucketUser(T.ExpiringLinkClient):
    """api.bitbucket.org as the person (their OAuth token). Allowlisted endpoints only; no force, no deletions. Refreshes
    the access token (2 hour life) before a call when it is about to expire, and once more if Bitbucket answers 401."""
    NAME, LABEL, Error = "bitbucket", "Bitbucket", BitbucketError

    def __init__(self, link: dict, http: httpx.Client | None = None, *, base: str = API, **kw):
        super().__init__(link, http, base=base, **kw)
        self.write_repo: str | None = None               # the one workspace/slug this client may write to (set on create)

    def _refresh_request(self, refresh_token: str):
        return self.http.post(TOKEN_URL, data={"grant_type": "refresh_token", "refresh_token": refresh_token},
                              auth=(self.cfg.client_id, self.cfg.client_secret),
                              headers={"accept": "application/json", "user-agent": "arachne"})

    def _link_from_token(self, d, login, now, old_refresh):
        return link_from_token(d, login, now, old_refresh)

    def _send(self, method, route, params, json_body, form):
        headers = {"authorization": f"Bearer {self.link['token']}", "accept": "application/json", "user-agent": "arachne"}
        kw = {"files": [(k, (None, v)) for k, v in form]} if form is not None else {"json": json_body}
        try:
            return self.http.request(method, self.base + route, params=params, headers=headers, **kw)
        except httpx.HTTPError as e:
            obs.log(log, logging.WARNING, "bitbucket request failed", error=type(e).__name__)
            raise self._unreachable() from None

    def request(self, method: str, path: str, *, params=None, json_body=None, form=None) -> httpx.Response:
        """`form` is a list of (field, text) sent as multipart/form-data (the /src commit endpoint)."""
        route = path.split("?")[0]
        if ".." in route or "//" in route or not any(r.match(route) for r in _ALLOW.get(method, [])):
            raise PermissionError(f"{method} {route} is not an allowed Bitbucket call")
        if (json_body is not None and json_body.get("force")) or (params and "force" in params):
            raise PermissionError("force updates are never allowed")
        if method == "POST":
            m = re.fullmatch(r"/repositories/([^/]+/[^/]+?)(/src)?", route)
            if not m or m.group(1).lower() != (self.write_repo or "").lower():
                raise PermissionError("writes are only allowed to the repository created in this request")
            if m.group(2):
                if not form or any(not isinstance(k, str) or not isinstance(v, str) for k, v in form):
                    raise PermissionError("a commit needs form fields")
                if any(k not in _SRC_FIXED and not k.startswith("/") for k, _ in form) or \
                        any(k in ("files", "parents", "author") for k, _ in form):
                    raise PermissionError("only file contents, message and branch may be sent")
                if json_body is not None: raise PermissionError("a commit is sent as a form")
            else:
                if form is not None or not isinstance(json_body, dict) or set(json_body) - _CREATE_KEYS or json_body.get("scm") != "git":
                    raise PermissionError("unexpected repository field")
        elif form is not None or json_body is not None:
            raise PermissionError("a read has no body")
        return self._call(lambda: self._send(method, route, params, json_body, form))

    def next_page(self, d, route: str):
        """(route, params) of the `next` URL of a paged answer, ONLY when it points back at this API on api.bitbucket.org
        for the same route; anything else is never followed (the token must not be sent to another host or endpoint)."""
        nxt = d.get("next") if isinstance(d, dict) else None
        if not isinstance(nxt, str): return None
        try:
            u = urlsplit(nxt)
            ok = (u.scheme == "https" and u.hostname == API_HOST and u.port in (None, 443) and not u.username
                  and u.path == "/2.0" + route)
        except ValueError:
            ok = False
        if not ok:
            obs.log(log, logging.WARNING, "bitbucket next page refused")
            return None
        return route, dict(parse_qsl(u.query))

    def user(self) -> dict:
        r = self.request("GET", "/user")
        if r.status_code != 200: raise BitbucketError("bitbucket_error", f"Bitbucket refused the request ({r.status_code}).", 502)
        d = self.json(r)
        who = (d.get("nickname") or d.get("display_name")) if isinstance(d, dict) else None
        if not isinstance(d, dict) or not isinstance(who, str) or not isinstance(d.get("account_id") or d.get("uuid"), str):
            raise BitbucketError("bitbucket_bad_response", "Bitbucket sent an unexpected answer.", 502)
        return {"login": re.sub(r"[\x00-\x1f\x7f]", "", who)[:100] or "you"}

    def workspaces(self) -> list[dict]:
        """The workspaces the person is a member of, following `next` (api.bitbucket.org only): [{slug, name}]."""
        out, route, params = [], "/user/workspaces", {"pagelen": 100}   # Bitbucket removed /workspaces; this lists the caller's own
        for i in range(MAX_PAGES):
            r = self.request("GET", route, params=params)
            if r.status_code != 200:
                if i == 0: raise BitbucketError("bitbucket_error", f"Bitbucket refused the request ({r.status_code}).", 502)
                break
            d = self.json(r)
            rows = d.get("values") if isinstance(d, dict) else None
            if not isinstance(rows, list): raise BitbucketError("bitbucket_bad_response", "Bitbucket sent an unexpected answer.", 502)
            for w in rows:       # rows are workspaces, or wrappers {"workspace": {...}} (the shape differs between API versions)
                w = w.get("workspace") if isinstance(w, dict) and isinstance(w.get("workspace"), dict) else w
                if isinstance(w, dict) and valid_workspace(w.get("slug")):
                    out.append({"slug": w["slug"], "name": str(w.get("name") or w["slug"])[:100]})
            nxt = self.next_page(d, "/user/workspaces")
            if not nxt: break
            route, params = nxt
        return out


def exchange_code(http, cfg: OAuthConfig, code: str, now: float | None = None) -> dict:
    """Server-side code -> token pair (HTTP Basic with the consumer's key and secret). Raises BitbucketError without ever
    echoing Bitbucket's body."""
    try:
        r = http.post(TOKEN_URL, data={"grant_type": "authorization_code", "code": code}, auth=(cfg.client_id, cfg.client_secret),
                      headers={"accept": "application/json", "user-agent": "arachne"})
        d = r.json() if r.status_code == 200 else {}
        if r.status_code != 200: obs.log(log, logging.WARNING, "bitbucket token endpoint answered", status=r.status_code)
    except Exception as e:
        obs.log(log, logging.WARNING, "bitbucket token exchange failed", error=type(e).__name__)
        raise BitbucketError("token_exchange_failed", "token exchange failed", 400) from None
    return link_from_token(d, "", time.time() if now is None else now)


# ---------------------------------------------------------------- repositories
def _safe_repo(r) -> dict | None:
    if not isinstance(r, dict) or not valid_full_name(r.get("full_name")): return None
    s = lambda v, n=100: v[:n] if isinstance(v, str) else None
    main = r.get("mainbranch") if isinstance(r.get("mainbranch"), dict) else {}
    href = ((r.get("links") or {}).get("html") or {}).get("href") if isinstance(r.get("links"), dict) else None
    web = href if isinstance(href, str) and href.startswith(f"https://{HOST}/") and len(href) < 300 else None
    return {"full_name": r["full_name"], "name": s(r.get("name")), "owner": r["full_name"].split("/")[0],
            "visibility": "public" if r.get("is_private") is False else "private",       # unknown counts as private
            "language": s(r.get("language"), 40) or None, "default_branch": s(main.get("name")),
            "pushed_at": s(r.get("updated_on"), 40), "archived": False, "fork": False, "html_url": web}


def list_repos(bb: BitbucketUser, workspace: str, q: str = "", page: int = 1, per_page: int = 30) -> dict:
    """One workspace's repositories the person is a member of, newest first. Bitbucket filters by name server-side."""
    if not valid_workspace(workspace):
        raise BitbucketError("invalid_workspace", "Choose a workspace.", 422, "workspace")
    page, per_page = max(1, min(int(page), 1000)), max(1, min(int(per_page), 100))
    params = {"role": "member", "sort": "-updated_on", "pagelen": per_page, "page": page}
    q = re.sub(r"[^A-Za-z0-9._ -]", "", (q or "").strip())[:100].strip()
    if q: params["q"] = f'name ~ "{q}"'
    route = f"/repositories/{quote(workspace, safe='')}"
    r = bb.request("GET", route, params=params)
    if r.status_code in (403, 404):
        raise BitbucketError("workspace_not_found", "Your Bitbucket sign-in cannot see that workspace.", 404, "workspace")
    if r.status_code != 200: raise BitbucketError("bitbucket_error", f"Bitbucket refused the request ({r.status_code}).", 502)
    d = bb.json(r)
    rows = d.get("values") if isinstance(d, dict) else None
    if not isinstance(rows, list): raise BitbucketError("bitbucket_bad_response", "Bitbucket sent an unexpected answer.", 502)
    more = bb.next_page(d, route) is not None
    return {"repos": [x for x in map(_safe_repo, rows) if x], "page": page, "per_page": per_page, "has_more": more,
            "truncated": False, "workspace": workspace}


def connect_repos(svc, bb: BitbucketUser, tenant: str, actor: str, account_id, names, can_store_token: bool = True) -> list[dict]:
    """Normal connections through connections.connect (so everything downstream is unchanged). The repository is first read
    with the person's own token: they must be able to see it. A public one connects without a token (scan and fix); a
    private one stores the current access token as that connection's own secret."""
    from .metering.entitlements import Denied
    from .service import NotFound
    if not isinstance(names, list) or not names or len(names) > MAX_CONNECT:
        raise BitbucketError("invalid_repos", f"Choose between 1 and {MAX_CONNECT} repositories.", 422, "repos")
    seen, out = set(), []
    for raw in names:
        name = raw.strip() if isinstance(raw, str) else ""
        if not valid_full_name(name):
            out.append({"full_name": str(raw)[:60], "ok": False, "error": "invalid_repo", "detail": "That is not workspace/repo."}); continue
        if name.lower() in seen: continue
        seen.add(name.lower())
        ws, slug = name.split("/")
        r = bb.request("GET", f"/repositories/{quote(ws, safe='')}/{quote(slug, safe='')}")
        if r.status_code != 200:
            out.append({"full_name": name, "ok": False, "error": "not_found",
                        "detail": "Your Bitbucket sign-in cannot see this repository."}); continue
        meta = _safe_repo(bb.json(r))
        if meta is None:
            out.append({"full_name": name, "ok": False, "error": "bitbucket_bad_response", "detail": "Bitbucket sent an unexpected answer."}); continue
        if meta["visibility"] == "private" and not can_store_token:
            out.append({"full_name": name, "ok": False, "error": "insufficient_scope",
                        "detail": "Connecting a private repository needs an owner or admin role in this organisation."}); continue
        try:
            conn = C.connect(svc, tenant, actor, account_id, "bitbucket", meta["full_name"],
                             token=bb.token if meta["visibility"] == "private" else None, linked_by=account_id)
            out.append({"full_name": meta["full_name"], "ok": True, "connection": conn})
        except C.ConnectError as e:
            out.append({"full_name": name, "ok": False, "error": e.code, "detail": e.detail})
        except Denied as e:
            out.append({"full_name": name, "ok": False, "error": "limit_reached", "detail": getattr(e.decision, "detail", None) or "Your plan's repository limit is reached."})
        except NotFound:
            out.append({"full_name": name, "ok": False, "error": "not_found", "detail": "Organisation not found."})
    return out


# ---------------------------------------------------------------- create a repository and push the scaffold
def publish(bb: BitbucketUser, files: dict[str, str], repo_name: str, private: bool, owner: str | None, message: str) -> dict:
    """Create `workspace/repo_name` (a workspace the person belongs to), then put every file in it as ONE commit through the
    src API (multipart, never forced, nothing deleted). Fails clearly if the name is taken."""
    name = check_repo_name(repo_name)
    if not isinstance(owner, str) or not owner:
        raise BitbucketError("owner_required", "Choose the workspace to create the repository in.", 422, "owner")
    not_allowed = BitbucketError("owner_not_allowed", "You can only create a repository in a workspace you belong to.", 403, "owner")
    if not valid_workspace(owner): raise not_allowed
    hit = next((w for w in bb.workspaces() if w["slug"].lower() == owner.lower()), None)
    if hit is None: raise not_allowed
    ws, slug = hit["slug"], name.lower()
    bb.write_repo = f"{ws}/{slug}"
    base = f"/repositories/{quote(ws, safe='')}/{quote(slug, safe='')}"
    taken = BitbucketError("name_exists", f"A repository named {name} already exists in that workspace. Choose another name; "
                           "nothing was created or changed.", 409, "repo_name")
    r = bb.request("GET", base)
    if r.status_code == 200: raise taken
    if r.status_code == 403: raise taken                  # a repository with that name exists that this sign-in cannot see
    if r.status_code != 404:
        raise BitbucketError("bitbucket_error", f"Bitbucket could not check the name ({r.status_code}).", 502)
    r = bb.request("POST", base, json_body={"scm": "git", "is_private": bool(private), "name": name})
    if r.status_code == 400 and "already exists" in r.text.lower(): raise taken
    if r.status_code in (403, 404):
        raise BitbucketError("bitbucket_forbidden", "Bitbucket did not allow creating a repository there. You need permission to create "
                             "repositories in the workspace, and Arachne's Bitbucket consumer needs the Repositories: Admin "
                             "permission. Ask your operator to tick Admin on the consumer, then Disconnect Bitbucket and "
                             "Continue with Bitbucket again so the new permission is granted.", 403)
    if r.status_code not in (200, 201):
        raise BitbucketError("bitbucket_error", f"Bitbucket refused to create the repository ({r.status_code}).", 502)
    made = bb.json(r)
    full = made.get("full_name") if isinstance(made, dict) else None
    if not valid_full_name(full) or full.lower() != f"{ws}/{slug}".lower():
        raise BitbucketError("bitbucket_bad_response", "Bitbucket sent an unexpected answer.", 502)
    href = ((made.get("links") or {}).get("html") or {}).get("href") if isinstance(made.get("links"), dict) else None
    web = href if isinstance(href, str) and href.startswith(f"https://{HOST}/") else f"https://{HOST}/{full}"
    repo_out = {"full_name": full, "html_url": web, "visibility": "private" if private else "public", "default_branch": "main"}

    def partial(why: str):
        return BitbucketError("publish_incomplete", f"The repository {full} was created but the files could not be pushed ({why}). "
                              "Open it on Bitbucket to add them, or delete it there and try again.", 502, repo=repo_out)
    try:
        form = [("message", message), ("branch", "main")] + [("/" + p.lstrip("/"), c) for p, c in sorted(files.items())]
        r = bb.request("POST", base + "/src", form=form)
        if r.status_code != 201: raise partial("the commit was refused")
    except BitbucketError as e:
        if e.code == "publish_incomplete": raise
        raise partial(e.code.replace("_", " ")) from None
    m = re.search(r"/commits?/([0-9a-f]{7,64})\Z", r.headers.get("location", ""))
    if m: repo_out["commit"] = m.group(1)
    return {"repo": repo_out, "files": len(files)}
