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
import json, shutil
from pathlib import Path
from .npm import NpmEcosystem
from .base import TestReport, parse_tap


class MeteorEcosystem(NpmEcosystem):
    name = "meteor"
    pack_name = "meteor"
    cmd = ["meteor", "npm"]
    manifest_files = (".meteor",)
    maturity = "stable (flow tested with a meteor SHIM; real Meteor never run in this repo)"

    def detect(self, repo: Path) -> bool:
        return (Path(repo) / ".meteor").is_dir() and (Path(repo) / "package.json").exists()

    def missing_tool(self):
        return None if shutil.which("meteor") else "meteor binary not installed in the sandbox image; cannot reinstall or test"

    def uncovered(self, repo: Path) -> list[dict]:
        out, vf = [], Path(repo) / ".meteor" / "versions"
        if vf.exists():
            for line in vf.read_text().splitlines():
                if "@" in line and not line.startswith("#"):
                    n, v = line.strip().split("@", 1)
                    out.append({"package": n, "version": v, "source": "atmosphere/meteor core",
                                "reason": "not covered by vulnerability data (OSV/GHSA do not index Atmosphere packages)"})
        return out

    def run_tests(self, repo, sb):
        pj = json.loads((Path(repo) / "package.json").read_text())
        if "test" not in pj.get("scripts", {}): return TestReport(False, raw_tail="package.json declares no test script")
        r = sb.run([*self.cmd, "test"], repo)
        rep = parse_tap(r.out)
        if rep.total == 0:
            rep = TestReport(True, ["npm test (exit status only)"] if r.ok else [], [] if r.ok else ["npm test (exit status only)"], [])
        rep.raw_tail = (r.out + r.err)[-400:]
        return rep
