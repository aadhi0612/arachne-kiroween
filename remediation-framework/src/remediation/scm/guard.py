"""Hard guardrails for the GitHub adapter. The operator's token is a CLASSIC token with broad scopes that cannot be narrowed on GitHub's side,
so the limits live HERE, in code, and are enforced at the single choke point every request passes through (before any network I/O).

Allowed (and nothing else):
  GET  repo, ref heads, contents, pulls (list/get)                       - reads
  POST git/refs        only refs/heads/remediation/<8hex>-<case>          - create branch
  PUT  contents/<path> only on such a branch, never under .github/        - create/update files
  POST pulls           only head=remediation/..., base=<base_branch>      - open PR
  POST issues/<n>/comments only on PRs created by this guard instance     - comment on own PR
There is NO code path for DELETE, PATCH, merge, force-push, ref updates, workflows, settings, org/admin, GraphQL, or any other repo.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field

BRANCH_RE = re.compile(r"^remediation/[0-9a-f]{8}-[a-z0-9][a-z0-9._-]{0,60}$")


class GuardViolation(PermissionError):
    """Raised BEFORE any request is sent."""


@dataclass
class GitHubGuard:
    allowed_repo: str
    base_branch: str = "main"
    dry_run: bool = True
    max_writes: int = 20
    max_open_prs: int = 10
    writes: int = 0
    planned: list = field(default_factory=list)
    created_prs: set = field(default_factory=set)

    def __post_init__(self):
        if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", self.allowed_repo): raise ValueError("allowed_repo must be owner/repo")
        self.allowed_repo = self.allowed_repo.lower()
        if self.max_writes > 20 or self.max_open_prs > 10: raise ValueError("limits above the hard caps (20 writes / 10 open PRs) are not permitted")

    def check_repo(self, full_name: str):
        if full_name.lower() != self.allowed_repo:
            raise GuardViolation(f"repository {full_name!r} is not on the allowlist")

    def authorize(self, method: str, path: str, body: dict | None) -> str:
        """Returns 'read' or 'write'; raises GuardViolation otherwise."""
        method = method.upper(); path = path.split("?")[0]; body = body or {}
        prefix = f"/repos/{self.allowed_repo}"
        if path.lower() != prefix and not path.lower().startswith(prefix + "/"):
            raise GuardViolation(f"endpoint {method} {path} is outside the allowlisted repo")
        rest = path[len(prefix):]
        if ".." in rest or "//" in rest: raise GuardViolation("path traversal")
        if method == "GET":
            if rest == "" or rest == "/pulls" or re.fullmatch(r"/pulls/\d+", rest) or re.fullmatch(r"/git/ref/heads/[\w./-]+", rest) \
                    or rest.startswith("/contents/"):
                return "read"
        elif method == "POST":
            if rest == "/git/refs":
                ref = str(body.get("ref", ""))
                if not (ref.startswith("refs/heads/") and BRANCH_RE.match(ref[len("refs/heads/"):])): raise GuardViolation(f"branch ref {ref!r} must match remediation/<id>-<case>")
                if set(body) - {"ref", "sha"}: raise GuardViolation("unexpected fields in ref creation")
                return "write"
            if rest == "/pulls":
                if not BRANCH_RE.match(str(body.get("head", ""))): raise GuardViolation("PR head must be a remediation/ branch")
                if body.get("base") != self.base_branch: raise GuardViolation(f"PR base must be {self.base_branch}")
                if set(body) - {"title", "head", "base", "body", "draft"}: raise GuardViolation("unexpected fields in PR creation")
                return "write"
            m = re.fullmatch(r"/issues/(\d+)/comments", rest)
            if m:
                if int(m.group(1)) not in self.created_prs: raise GuardViolation("comments are only allowed on PRs created by this run")
                if set(body) - {"body"}: raise GuardViolation("unexpected fields in comment")
                return "write"
        elif method == "PUT" and rest.startswith("/contents/"):
            file_path = rest[len("/contents/"):]
            if file_path.startswith(".github/") or file_path.lower().startswith(".github"): raise GuardViolation("workflow/.github files may never be written")
            if not BRANCH_RE.match(str(body.get("branch", ""))): raise GuardViolation("file writes must target a remediation/ branch (never the default branch)")
            if set(body) - {"message", "content", "branch", "sha"}: raise GuardViolation("unexpected fields in contents write")
            return "write"
        raise GuardViolation(f"{method} {path} is not an allowlisted endpoint")

    def spend_write(self):
        if self.writes >= self.max_writes: raise GuardViolation(f"write budget exhausted ({self.max_writes} per run)")
        self.writes += 1
