"""Azure DevOps Repos adapter (REST 7.1) - BETA: verified against Microsoft's documented request/response shapes with
mocked HTTP only, not yet against a live account.

Endpoints (all under https://dev.azure.com/{org}/{project}/_apis/git/repositories/{repo}, api-version=7.1;
learn.microsoft.com/rest/api/azure/devops/git/):
  GET  .../repositories/{repo}                                   defaultBranch ("refs/heads/main")
  GET  .../refs?filter=heads/{name}                              value[0].objectId
  GET  .../items?path=/x&versionDescriptor.version=<sha>&versionDescriptor.versionType=commit   exists? (add vs edit)
  POST .../pushes {refUpdates:[{name, oldObjectId}], commits:[{comment, changes:[{changeType add|edit, item.path,
       newContent{content, contentType: rawtext}}]}]}            one commit; oldObjectId = base sha (new branch) or
                                                                 the branch tip (idempotent retry)
  GET  .../pullrequests?searchCriteria.sourceRefName=...&searchCriteria.status=active
  POST .../pullrequests {sourceRefName, targetRefName, title, description}
Auth: personal access token as HTTP Basic with an empty user name
(learn.microsoft.com/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate).
Scope: "Code (Read & write)" = vso.code_write, which covers pushes AND creating pull requests
(learn.microsoft.com/azure/devops/integrate/get-started/authentication/oauth#scopes). "Pull Request Threads"
(vso.threads_full) is only for PR comment threads and is not needed.
"""
from __future__ import annotations

import base64
import re
from urllib.parse import quote

from .base import PullRequest
from .guard import GuardViolation
from .rest import RestAdapter, ScmError


class AzureDevOpsAdapter(RestAdapter):
    name, label = "azure", "Azure DevOps"

    @property
    def _parts(self):
        return self.guard.allowed_repo.split("/")

    @property
    def prefix(self):
        org, project, repo = (quote(x, safe="") for x in self._parts)
        return f"https://dev.azure.com/{org}/{project}/_apis/git/repositories/{repo}"

    def default_params(self):
        return {"api-version": "7.1"}

    def auth_headers(self, token):
        return {"Authorization": "Basic " + base64.b64encode(f":{token}".encode()).decode()}

    def authorize(self, method, rest, body):
        g = self.guard
        if method == "GET":
            if rest in ("", "/refs", "/items", "/pullrequests"):
                return "read"
        elif method == "POST":
            if rest == "/pushes":
                g.check_body(body, {"refUpdates", "commits"})
                refs, commits = body.get("refUpdates") or [], body.get("commits") or []
                if len(refs) != 1 or set(refs[0]) - {"name", "oldObjectId"} or len(commits) != 1:
                    raise GuardViolation("exactly one ref update and one commit per push")
                name = str(refs[0].get("name", ""))
                if not name.startswith("refs/heads/"): raise GuardViolation("only branch refs may be updated")
                g.check_branch(name[len("refs/heads/"):])
                if not re.fullmatch(r"[0-9a-f]{40}", str(refs[0].get("oldObjectId", ""))) or set(refs[0]["oldObjectId"]) == {"0"}:
                    raise GuardViolation("pushes must name the commit they build on")
                g.check_body(commits[0], {"comment", "changes"})
                files = {}
                for ch in commits[0].get("changes") or []:
                    if set(ch) - {"changeType", "item", "newContent"} or ch.get("changeType") not in ("add", "edit"):
                        raise GuardViolation("only add/edit changes are allowed")
                    files[str((ch.get("item") or {}).get("path", ""))] = (ch.get("newContent") or {}).get("content")
                g.check_files(files)
                return "write"
            if rest == "/pullrequests":
                g.check_body(body, {"sourceRefName", "targetRefName", "title", "description"})
                src, dst = str(body.get("sourceRefName", "")), str(body.get("targetRefName", ""))
                if not src.startswith("refs/heads/") or not dst.startswith("refs/heads/"):
                    raise GuardViolation("PR refs must be branches")
                g.check_branch(src[len("refs/heads/"):]); g.check_base(dst[len("refs/heads/"):])
                return "write"
        raise GuardViolation(f"{method} {rest or '/'} is not an allowlisted endpoint")

    # ---- SCMAdapter
    def get_repo(self, full_name):
        self.guard.check_repo(full_name)
        return self._request("GET", "")

    def _head(self, branch):
        refs = (self._request("GET", "/refs", params={"filter": f"heads/{branch}"}) or {}).get("value") or []
        exact = [r for r in refs if r.get("name") == f"refs/heads/{branch}"]
        return exact[0]["objectId"] if exact else None

    def default_branch_sha(self, full_name):
        ref = self.get_repo(full_name).get("defaultBranch") or ""
        if not ref.startswith("refs/heads/"): raise ScmError(self.label, 0, "repository has no default branch")
        b = ref[len("refs/heads/"):]
        self.guard.base_branch = b
        return b, self._head(b)

    def clone_url(self, full_name):
        org, project, repo = (quote(x) for x in full_name.split("/"))
        return f"https://dev.azure.com/{org}/{project}/_git/{repo}"

    def push_branch(self, full_name, branch, files, base_sha, message):
        self.guard.check_repo(full_name); self.guard.check_files(files); self.guard.check_branch(branch)
        tip = self._head(branch)
        on = tip or base_sha
        changes = []
        for path, content in files.items():
            p = "/" + path.lstrip("/")
            try:
                self._request("GET", "/items", params={"path": p, "versionDescriptor.version": on,
                                                       "versionDescriptor.versionType": "commit"})
                kind = "edit"
            except ScmError as e:
                if e.status != 404: raise
                kind = "add"
            changes.append({"changeType": kind, "item": {"path": p}, "newContent": {"content": content, "contentType": "rawtext"}})
        self._request("POST", "/pushes", json={"refUpdates": [{"name": f"refs/heads/{branch}", "oldObjectId": on}],
                                               "commits": [{"comment": message, "changes": changes}]})
        return branch

    def _pr_url(self, pr_id):
        org, project, repo = (quote(x) for x in self._parts)
        return f"https://dev.azure.com/{org}/{project}/_git/{repo}/pullrequest/{pr_id}"

    def open_pull_request(self, full_name, branch, base, title, body):
        self.guard.check_repo(full_name); self.guard.check_branch(branch); self.guard.check_base(base)
        existing = (self._request("GET", "/pullrequests", params={"searchCriteria.sourceRefName": f"refs/heads/{branch}",
                                                                  "searchCriteria.status": "active"}) or {}).get("value") or []
        if existing:
            return PullRequest(existing[0]["pullRequestId"], self._pr_url(existing[0]["pullRequestId"]), branch, created=False)
        active = (self._request("GET", "/pullrequests", params={"searchCriteria.status": "active", "$top": 100}) or {}).get("value") or []
        if len(active) >= self.guard.max_open_prs:
            raise GuardViolation(f"open PR cap reached ({self.guard.max_open_prs})")
        pr = self._request("POST", "/pullrequests", json={"sourceRefName": f"refs/heads/{branch}",
                                                          "targetRefName": f"refs/heads/{base}", "title": title,
                                                          "description": body[:4000]})
        self.guard.created_prs.add(pr["pullRequestId"])
        return PullRequest(pr["pullRequestId"], self._pr_url(pr["pullRequestId"]), branch, created=True)
