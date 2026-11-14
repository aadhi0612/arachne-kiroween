"""SCM adapter interface. GitHub (live-tested), GitLab, Bitbucket Cloud and Azure DevOps (beta: mocked HTTP against the
documented API shapes) implement it; scm/registry.py maps a connection's provider to its adapter."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol


@dataclass
class PullRequest:
    number: int
    url: str
    branch: str
    created: bool          # False when an existing PR for the branch was reused (idempotent)


class SCMAdapter(Protocol):
    name: str
    def get_repo(self, full_name: str) -> dict: ...
    def default_branch_sha(self, full_name: str) -> tuple[str, str]: ...
    def clone_url(self, full_name: str) -> str: ...
    def push_branch(self, full_name: str, branch: str, files: dict[str, str | None], base_sha: str, message: str) -> str: ...
    def open_pull_request(self, full_name: str, branch: str, base: str, title: str, body: str) -> PullRequest: ...
