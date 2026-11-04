"""Local SCM used by the demo/e2e: 'pull requests' are JSON files under a directory. Same Protocol as GitHub."""
from __future__ import annotations
import json
from pathlib import Path
from .base import PullRequest


class LocalSCM:
    name = "local"
    def __init__(self, root: Path): self.root = Path(root); self.root.mkdir(parents=True, exist_ok=True)
    def get_repo(self, full_name): return {"default_branch": "main"}
    def default_branch_sha(self, full_name): return "main", "0" * 40
    def clone_url(self, full_name): return str(self.root / full_name)
    def push_branch(self, full_name, branch, files, base_sha, message):
        d = self.root / "branches" / full_name.replace("/", "__") / branch.replace("/", "_"); d.mkdir(parents=True, exist_ok=True)
        (d / "files.json").write_text(json.dumps(files, indent=1)); return branch
    def open_pull_request(self, full_name, branch, base, title, body):
        p = self.root / "prs" / f"{full_name.replace('/', '__')}__{branch.replace('/', '_')}.json"
        created = not p.exists(); p.parent.mkdir(parents=True, exist_ok=True)
        if created: p.write_text(json.dumps({"title": title, "branch": branch, "base": base, "body": body}, indent=1))
        return PullRequest(1, f"file://{p}", branch, created)
