"""Bitbucket Cloud adapter (REST 2.0) - BETA: verified against Atlassian's documented request/response shapes with
mocked HTTP only, not yet against a live account.

Endpoints (all under /2.0/repositories/{workspace}/{repo_slug}; developer.atlassian.com/cloud/bitbucket/rest/):
  GET  /repositories/{w}/{r}                                  mainbranch.name, is_private
  GET  /repositories/{w}/{r}/refs/branches/{name}             target.hash
  POST /repositories/{w}/{r}/src   (form: message, branch, parents, <path>=<content>)   one commit; creates the
       branch from `parents` when it does not exist yet. The `files` field (deletions) is never sent.
  GET  /repositories/{w}/{r}/pullrequests?q=source.branch.name="..." AND state="OPEN"
  POST /repositories/{w}/{r}/pullrequests {title, description, source.branch.name, destination.branch.name}
Auth: `Authorization: Bearer <repository access token>` (support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/).
Scopes: `repository:write` ("Repositories: Write") and `pullrequest:write` ("Pull requests: Write")
(support.atlassian.com/bitbucket-cloud/docs/repository-access-token-permissions/). App passwords are deprecated by
Atlassian and are not supported here.
"""
from __future__ import annotations

import re
from urllib.parse import quote

from .base import PullRequest
from .guard import GuardViolation
from .rest import RestAdapter, ScmError

_SRC_META = {"message", "branch", "parents"}


class BitbucketAdapter(RestAdapter):
    name, label = "bitbucket", "Bitbucket"
    api = "https://api.bitbucket.org/2.0"

    @property
    def prefix(self):
        ws, slug = self.guard.allowed_repo.split("/")
        return f"{self.api}/repositories/{quote(ws, safe='')}/{quote(slug, safe='')}"

    def auth_headers(self, token):
        return {"Authorization": f"Bearer {token}"}

    def authorize(self, method, rest, body):
        g = self.guard
        if method == "GET":
            if rest in ("", "/pullrequests") or re.fullmatch(r"/refs/branches/[\w./%-]+", rest):
                return "read"
        elif method == "POST":
            if rest == "/src":
                body = dict(body or {})
                if "files" in body: raise GuardViolation("file deletion is not supported")
                g.check_branch(body.get("branch"))
                g.check_files({k: v for k, v in body.items() if k not in _SRC_META})
                return "write"
            if rest == "/pullrequests":
                g.check_body(body, {"title", "description", "source", "destination"})
                g.check_branch(((body.get("source") or {}).get("branch") or {}).get("name"))
                g.check_base(((body.get("destination") or {}).get("branch") or {}).get("name"))
                return "write"
        raise GuardViolation(f"{method} {rest or '/'} is not an allowlisted endpoint")

    # ---- SCMAdapter
    def get_repo(self, full_name):
        self.guard.check_repo(full_name)
        return self._request("GET", "")

    def _branch_head(self, name):
        try: return self._request("GET", f"/refs/branches/{quote(name, safe='/')}")["target"]["hash"]
        except ScmError as e:
            if e.status == 404: return None
            raise

    def default_branch_sha(self, full_name):
        b = self.get_repo(full_name)["mainbranch"]["name"]
        self.guard.base_branch = b
        return b, self._branch_head(b)

    def clone_url(self, full_name):
        return f"https://bitbucket.org/{full_name}.git"

    def push_branch(self, full_name, branch, files, base_sha, message):
        self.guard.check_repo(full_name); self.guard.check_files(files); self.guard.check_branch(branch)
        form = {"message": message, "branch": branch}
        if self._branch_head(branch) is None:     # new branch from the base; an existing one gets a commit on its tip
            form["parents"] = base_sha
        for path, content in files.items():
            form["/" + path.lstrip("/")] = content
        self._request("POST", "/src", data=form)
        return branch

    def open_pull_request(self, full_name, branch, base, title, body):
        self.guard.check_repo(full_name); self.guard.check_branch(branch); self.guard.check_base(base)
        existing = (self._request("GET", "/pullrequests",
                                  params={"q": f'source.branch.name="{branch}" AND state="OPEN"'}) or {}).get("values") or []
        if existing:
            return PullRequest(existing[0]["id"], existing[0]["links"]["html"]["href"], branch, created=False)
        open_prs = (self._request("GET", "/pullrequests", params={"state": "OPEN", "pagelen": 50}) or {}).get("values") or []
        if len(open_prs) >= self.guard.max_open_prs:
            raise GuardViolation(f"open PR cap reached ({self.guard.max_open_prs})")
        pr = self._request("POST", "/pullrequests", json={"title": title, "description": body,
                                                          "source": {"branch": {"name": branch}},
                                                          "destination": {"branch": {"name": base}}})
        self.guard.created_prs.add(pr["id"])
        return PullRequest(pr["id"], pr["links"]["html"]["href"], branch, created=True)
