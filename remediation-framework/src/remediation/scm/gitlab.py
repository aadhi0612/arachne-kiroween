"""GitLab adapter (REST API v4) - BETA: verified against GitLab's documented request/response shapes with mocked HTTP
only, not yet against a live account.

Endpoints (all under /api/v4/projects/:id, :id = the URL-encoded project path; the token reaches nothing else):
  GET  /projects/:id                                     default_branch      docs.gitlab.com/api/projects/#get-a-single-project
  GET  /projects/:id/repository/branches/:branch         commit.id           docs.gitlab.com/api/branches/
  POST /projects/:id/repository/branches {branch, ref}   create branch
  GET  /projects/:id/repository/files/:path?ref=         exists? (create vs update)   docs.gitlab.com/api/repository_files/
  POST /projects/:id/repository/commits {branch, commit_message, actions[create|update]}   docs.gitlab.com/api/commits/
  GET  /projects/:id/merge_requests?source_branch=&state=opened
  POST /projects/:id/merge_requests {source_branch, target_branch, title, description}     docs.gitlab.com/api/merge_requests/
Auth: `Authorization: Bearer <token>` (OAuth token from "Continue with GitLab", or a personal, project or group access token;
the `PRIVATE-TOKEN` header would not accept an OAuth token). Scope: `api` - creating a merge request
through the REST API needs `api`; `write_repository` alone only covers git-over-HTTPS
(docs.gitlab.com/user/profile/personal_access_tokens/#personal-access-token-scopes,
 docs.gitlab.com/user/project/settings/project_access_tokens/), role Developer or higher.
"""
from __future__ import annotations

import re
from urllib.parse import quote

from .base import PullRequest
from .guard import BRANCH_RE, GuardViolation
from .rest import RestAdapter, ScmError


class GitLabAdapter(RestAdapter):
    name, label = "gitlab", "GitLab"

    def __init__(self, token_provider, guard, *, host="gitlab.com", **kw):
        super().__init__(token_provider, guard, **kw)
        self.host = host

    @property
    def prefix(self):
        return f"https://{self.host}/api/v4/projects/{quote(self.guard.allowed_repo, safe='')}"

    def auth_headers(self, token):
        return {"Authorization": f"Bearer {token}"}

    def authorize(self, method, rest, body):
        g = self.guard
        if method == "GET":
            if rest == "" or rest == "/merge_requests" or re.fullmatch(r"/repository/branches/[^/]+", rest) \
                    or re.fullmatch(r"/repository/files/[^/]+", rest):
                return "read"
        elif method == "POST":
            if rest == "/repository/branches":
                g.check_body(body, {"branch", "ref"}); g.check_branch(body.get("branch"))
                return "write"
            if rest == "/repository/commits":
                g.check_body(body, {"branch", "commit_message", "actions"}); g.check_branch(body.get("branch"))
                acts = body.get("actions") or []
                if any(set(a) - {"action", "file_path", "content"} or a.get("action") not in ("create", "update") for a in acts):
                    raise GuardViolation("only create/update file actions are allowed")
                g.check_files({a.get("file_path"): a.get("content") for a in acts})
                return "write"
            if rest == "/merge_requests":
                g.check_body(body, {"source_branch", "target_branch", "title", "description"})
                g.check_branch(body.get("source_branch")); g.check_base(body.get("target_branch"))
                return "write"
        raise GuardViolation(f"{method} {rest or '/'} is not an allowlisted endpoint")

    # ---- SCMAdapter
    def get_repo(self, full_name):
        self.guard.check_repo(full_name)
        return self._request("GET", "")

    def default_branch_sha(self, full_name):
        repo = self.get_repo(full_name)
        b = repo["default_branch"]
        self.guard.base_branch = b
        br = self._request("GET", f"/repository/branches/{quote(b, safe='')}")
        return b, br["commit"]["id"]

    def clone_url(self, full_name):
        return f"https://{self.host}/{full_name}.git"

    def push_branch(self, full_name, branch, files, base_sha, message):
        self.guard.check_repo(full_name); self.guard.check_files(files)
        if not BRANCH_RE.match(branch): raise GuardViolation("branch must match remediation/<id>-<case>")
        try:
            self._request("POST", "/repository/branches", json={"branch": branch, "ref": base_sha})
        except ScmError as e:
            if e.status != 400: raise          # 400 "Branch already exists": reuse (idempotent retry)
        actions = []
        for path, content in files.items():
            try:
                self._request("GET", f"/repository/files/{quote(path, safe='')}", params={"ref": branch})
                kind = "update"
            except ScmError as e:
                if e.status != 404: raise
                kind = "create"
            actions.append({"action": kind, "file_path": path, "content": content})
        self._request("POST", "/repository/commits", json={"branch": branch, "commit_message": message, "actions": actions})
        return branch

    def open_pull_request(self, full_name, branch, base, title, body):
        self.guard.check_repo(full_name); self.guard.check_branch(branch); self.guard.check_base(base)
        existing = self._request("GET", "/merge_requests", params={"source_branch": branch, "state": "opened"}) or []
        if existing:
            return PullRequest(existing[0]["iid"], existing[0]["web_url"], branch, created=False)
        open_mrs = self._request("GET", "/merge_requests", params={"state": "opened", "per_page": 100}) or []
        if len(open_mrs) >= self.guard.max_open_prs:
            raise GuardViolation(f"open merge request cap reached ({self.guard.max_open_prs})")
        mr = self._request("POST", "/merge_requests", json={"source_branch": branch, "target_branch": base,
                                                            "title": title, "description": body})
        self.guard.created_prs.add(mr["iid"])
        return PullRequest(mr["iid"], mr["web_url"], branch, created=True)
