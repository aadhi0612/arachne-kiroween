"""GitHub adapter (REST). Token comes from a SecretProvider callable at use-time (GitHub App installation token
in production; a PAT only for dev). Handles: conditional requests (ETag/304), primary and secondary rate limits,
5xx retries with jittered backoff, idempotent branch/PR creation. The orchestrator pushes ONLY the reviewed diff
(a file map), via the Git Data/Contents API: no git credentials ever enter the sandbox.
"""
from __future__ import annotations
import base64, logging, random, time
from typing import Callable
import httpx
from .base import PullRequest
from .guard import GitHubGuard, GuardViolation
from .. import obs

log = logging.getLogger("remediation.github")


class GitHubError(RuntimeError):
    def __init__(self, status, msg): super().__init__(f"GitHub {status}: {msg}"); self.status = status


class GitHubAdapter:
    name = "github"

    def __init__(self, token_provider: Callable[[], str], guard: GitHubGuard, base_url="https://api.github.com", client: httpx.Client | None = None,
                 max_retries=4, sleep=time.sleep, max_wait=120.0):
        if not isinstance(guard, GitHubGuard): raise TypeError("a GitHubGuard (repo allowlist, write budget) is mandatory")
        self.guard = guard
        self.tp, self.base = token_provider, base_url.rstrip("/")
        self.c = client or httpx.Client(timeout=30)
        self.max_retries, self.sleep, self.max_wait = max_retries, sleep, max_wait
        self._etags: dict[str, tuple[str, dict]] = {}

    def clone_token_provider(self, repo: str):
        """Token provider for `git clone` of `repo`, or None. Only the guard's single allowed repo ever gets the token,
        so a project row naming any other repo is cloned anonymously and can never be used to spend the credential."""
        try: self.guard.check_repo(repo)
        except PermissionError: return None
        return self.tp

    def _headers(self):
        return {"Authorization": f"Bearer {self.tp()}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}

    def _wait_for(self, r: httpx.Response, attempt: int) -> float | None:
        """Seconds to wait if this response is a rate limit / transient error, else None."""
        if r.status_code in (403, 429):
            ra = r.headers.get("retry-after")
            if ra: return float(ra)
            if r.headers.get("x-ratelimit-remaining") == "0":
                reset = float(r.headers.get("x-ratelimit-reset", "0"))
                return max(0.0, reset - time.time()) + 1
            if "secondary rate limit" in r.text.lower() or "abuse" in r.text.lower():
                return 30.0 * (attempt + 1)
            return None
        if r.status_code >= 500: return min(2 ** attempt, 30) + random.random()
        return None

    def _simulate(self, method, path, json):
        """Dry-run: nothing is sent and the token is never fetched."""
        rest = path.split("?")[0]
        self.guard.planned.append({"method": method, "path": path, "body": {k: (v if k != "content" else f"<{len(v)} b64 chars>") for k, v in (json or {}).items()}})
        if method == "GET":
            if rest.endswith("/pulls"): return []
            if "/git/ref/" in rest: return {"object": {"sha": "0" * 40}}
            if "/contents/" in rest: raise GitHubError(404, "dry-run: not found")
            return {"default_branch": self.guard.base_branch}
        if rest.endswith("/pulls"): return {"number": 0, "html_url": "dry-run://pull-request-not-created"}
        return {}

    def request(self, method, path, *, json=None, cache=False) -> dict | list | None:
        kind = self.guard.authorize(method, path, json)          # raises GuardViolation BEFORE any I/O
        if kind == "write": self.guard.spend_write()
        if self.guard.dry_run: return self._simulate(method, path, json)
        url = f"{self.base}{path}"
        for attempt in range(self.max_retries + 1):
            h = self._headers()
            if cache and method == "GET" and url in self._etags: h["If-None-Match"] = self._etags[url][0]
            r = self.c.request(method, url, headers=h, json=json)
            if r.status_code == 304 and url in self._etags:
                obs.GITHUB_304.inc(); return self._etags[url][1]
            wait = self._wait_for(r, attempt)
            if wait is not None:
                if wait > self.max_wait or attempt == self.max_retries:
                    raise GitHubError(r.status_code, f"rate limited / unavailable; would need to wait {wait:.0f}s")
                obs.GITHUB_RL.inc(); log.warning("github backoff %.1fs (status %s)", wait, r.status_code)
                self.sleep(wait); continue
            if r.status_code >= 400: raise GitHubError(r.status_code, r.text[:200])
            data = r.json() if r.content else None
            if cache and method == "GET" and r.headers.get("etag"): self._etags[url] = (r.headers["etag"], data)
            return data
        raise GitHubError(0, "unreachable")

    # ---- SCMAdapter
    def get_repo(self, full_name):
        self.guard.check_repo(full_name)
        return self.request("GET", f"/repos/{full_name}", cache=True)

    def default_branch_sha(self, full_name):
        self.guard.check_repo(full_name)
        repo = self.get_repo(full_name); b = repo["default_branch"]
        ref = self.request("GET", f"/repos/{full_name}/git/ref/heads/{b}")
        return b, ref["object"]["sha"]

    def clone_url(self, full_name): return f"https://github.com/{full_name}.git"    # no credentials embedded

    def push_branch(self, full_name, branch, files, base_sha, message):
        """Create branch (idempotent) and commit exactly `files` (path -> new content, None = delete)."""
        self.guard.check_repo(full_name)
        if any(c is None for c in files.values()): raise GuardViolation("file deletion is not supported")
        try:
            self.request("POST", f"/repos/{full_name}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": base_sha})
        except GitHubError as e:
            if e.status != 422: raise      # 422 = already exists: reuse (idempotent retry)
        for path, content in files.items():
            existing = None
            try: existing = self.request("GET", f"/repos/{full_name}/contents/{path}?ref={branch}")
            except GitHubError as e:
                if e.status != 404: raise
            body = {"message": message, "content": base64.b64encode(content.encode()).decode(), "branch": branch}
            if existing: body["sha"] = existing["sha"]
            self.request("PUT", f"/repos/{full_name}/contents/{path}", json=body)
        return branch

    def open_pull_request(self, full_name, branch, base, title, body):
        self.guard.check_repo(full_name)
        owner = full_name.split("/")[0]
        existing = self.request("GET", f"/repos/{full_name}/pulls?head={owner}:{branch}&state=open")
        if existing:
            return PullRequest(existing[0]["number"], existing[0]["html_url"], branch, created=False)
        open_prs = self.request("GET", f"/repos/{full_name}/pulls?state=open&per_page=100")
        if len(open_prs or []) >= self.guard.max_open_prs: raise GuardViolation(f"open PR cap reached ({self.guard.max_open_prs})")
        pr = self.request("POST", f"/repos/{full_name}/pulls", json={"title": title, "head": branch, "base": base, "body": body})
        self.guard.created_prs.add(pr["number"])
        return PullRequest(pr["number"], pr["html_url"], branch, created=True)
