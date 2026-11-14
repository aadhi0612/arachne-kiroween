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


# CI / pipeline definitions per provider: a remediation commit may never write them (a dependency bump has no reason
# to, and a pipeline edit runs code with the repository's own secrets).
CI_PATHS = (".github/", ".gitlab-ci.yml", ".gitlab/", "bitbucket-pipelines.yml", "azure-pipelines.yml", ".azure-pipelines/",
            ".azuredevops/", ".circleci/", "jenkinsfile", ".buildkite/", ".travis.yml", ".drone.yml")


@dataclass
class ConnectionGuard:
    """The per-connection guard of the GitLab / Bitbucket / Azure DevOps adapters (GitHubGuard's generalisation).
    A connection token is used for exactly ONE repository (`allowed_repo`, the connected one); every request is
    authorised here BEFORE any I/O by the adapter's single `_request` choke point:
      - the URL path must sit under that repository's own API prefix (adapters pass the prefix-relative rest);
      - each (method, rest) must match the adapter's endpoint allowlist; nothing else is reachable;
      - writes spend a budget (max 20 per run), branches must match remediation/<8hex>-<case>, files may not be
        deleted or be CI definitions, the PR base must be the repository's default branch, and no force/overwrite
        flag can pass (body field allowlists are per endpoint)."""
    provider: str
    allowed_repo: str
    base_branch: str | None = None
    max_writes: int = 20
    max_open_prs: int = 10
    writes: int = 0
    created_prs: set = field(default_factory=set)

    def __post_init__(self):
        if self.max_writes > 20 or self.max_open_prs > 10:
            raise ValueError("limits above the hard caps (20 writes / 10 open PRs) are not permitted")
        if not self.allowed_repo or ".." in self.allowed_repo:
            raise ValueError("allowed_repo is required")

    def check_repo(self, repo_id: str):
        if repo_id.lower() != self.allowed_repo.lower():
            raise GuardViolation(f"repository {repo_id!r} is not this connection's repository")

    @staticmethod
    def check_branch(branch: str):
        if not BRANCH_RE.match(str(branch or "")):
            raise GuardViolation("branch must match remediation/<id>-<case>")

    def check_base(self, base: str):
        if self.base_branch is None or base != self.base_branch:
            raise GuardViolation(f"PR base must be the default branch ({self.base_branch})")

    @staticmethod
    def check_files(files: dict):
        if not files:
            raise GuardViolation("nothing to commit")
        for path, content in files.items():
            if content is None:
                raise GuardViolation("file deletion is not supported")
            p = str(path).lstrip("/").lower()
            if not p or ".." in p.split("/") or "\\" in p:
                raise GuardViolation("path traversal")
            if any(p == c.rstrip("/") or p.startswith(c) for c in CI_PATHS):
                raise GuardViolation("CI/pipeline files may never be written")

    @staticmethod
    def check_body(body: dict | None, allowed: set[str]):
        extra = set(body or {}) - allowed
        if extra:
            raise GuardViolation(f"unexpected fields: {sorted(extra)}")

    def spend_write(self):
        if self.writes >= self.max_writes:
            raise GuardViolation(f"write budget exhausted ({self.max_writes} per run)")
        self.writes += 1
