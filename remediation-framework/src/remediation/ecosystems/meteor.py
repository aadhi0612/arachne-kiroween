"""Meteor stack adapter.  ASSUMPTION (flagged in docs/languages.md): the user asked to "also do meteor run cli command"; this is
interpreted as "treat Meteor as a supported stack". `meteor run` starts a dev server and is NEVER used as a gate.

- Detection: a `.meteor/` directory (checked before plain npm).
- npm dependencies: `meteor npm install --package-lock-only` to change, `meteor npm ci` for the clean-room reinstall, `meteor npm test`
  if package.json declares a test script (Meteor docs list `meteor test-packages` for package tests; there is no `meteor test`
  command used here). TAP output is parsed when present; otherwise the exit code is a single pseudo-test (weaker test delta: labelled).
- Atmosphere packages (.meteor/versions) are NOT covered by OSV/GHSA: they are reported as `not_covered`, never silently ignored.
- If the `meteor` binary is missing, the clean-room gate returns UNVERIFIABLE with that reason.
"""
from __future__ import annotations
import shutil
from pathlib import Path
from .npm import NpmEcosystem


class MeteorEcosystem(NpmEcosystem):
    name = "meteor"
    pack_name = "meteor"
    cmd = ["meteor", "npm"]
    manifest_files = (".meteor",)
    maturity = "stable (flow tested with a meteor SHIM; real Meteor never run in this repo)"

    def __init__(self, node_fallback: bool = False):
        self.node_fallback = node_fallback
        if node_fallback: self.cmd = ["npm"]          # explicit opt-in: Meteor binary absent, pure-Node helper verified with plain npm

    def detect(self, repo: Path) -> bool:
        return (Path(repo) / ".meteor").is_dir() and (Path(repo) / "package.json").exists()

    def missing_tool(self, sb=None):
        if self.node_fallback: return None if shutil.which("npm") else "npm not installed"
        if sb is not None and hasattr(sb, "image"): return None if sb.image_exists() else f"toolchain image {sb.image} is not built"
        return None if shutil.which("meteor") else "meteor binary not installed in the sandbox image; cannot reinstall or test"

    def uncovered(self, repo: Path) -> list[dict]:
        out = []
        for fn in ("versions", "packages"):
            vf = Path(repo) / ".meteor" / fn
            if not vf.exists(): continue
            for line in vf.read_text().splitlines():
                line = line.split("#")[0].strip()
                if "@" in line and not any(x["package"] == line.split("@")[0] for x in out):
                    n, v = line.split("@", 1)
                    out.append({"package": n, "version": v, "source": "atmosphere/meteor core",
                                "reason": "not covered by vulnerability data (OSV/GHSA do not index Atmosphere packages)"})
        return out
