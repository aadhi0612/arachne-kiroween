from __future__ import annotations
import json, re, shutil, sys, tempfile
from pathlib import Path
from .base import Ecosystem, Dep, TestReport, parse_junit
from ..vulndb.models import norm_name

LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)\s*(#.*)?$")


class PipEcosystem(Ecosystem):
    name = "pip"
    osv_name = "PyPI"
    manifest_files = ("requirements.txt",)
    lock_note = "requirements.txt with exact == pins is treated as the lockfile (no hashes in Phase 1)."

    def declared_deps(self, repo):
        out = []
        for l in (repo / "requirements.txt").read_text().splitlines():
            m = LINE.match(l)
            if m: out.append(Dep(norm_name("PyPI", m.group(1)), m.group(2), "PyPI", True, "requirements.txt"))
        return out

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = repo / "requirements.txt"; lines = p.read_text().splitlines(); hit = False
        for i, l in enumerate(lines):
            m = LINE.match(l)
            if m and norm_name("PyPI", m.group(1)) == dep.name:
                lines[i] = f"{m.group(1)}=={new_version}"; hit = True
        if not hit:       # transitive: pin via an additional exact requirement (override mechanic for pip)
            lines.append(f"{dep.name}=={new_version}")
        p.write_text("\n".join(lines) + "\n")
        return ["requirements.txt"]

    def _venv(self, repo): return repo / ".rvenv"

    def clean_install(self, repo, sb, registry_env):
        v = self._venv(repo)
        if v.exists(): shutil.rmtree(v)
        r = sb.run([sys.executable, "-m", "venv", str(v)], repo)
        if not r.ok: return r
        index = registry_env["REGISTRY_URL"].rstrip("/") + "/simple/"
        return sb.run([str(v / "bin/python"), "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check",
                       "--index-url", index, "-r", "requirements.txt"], repo)

    def installed_deps(self, repo, sb):
        r = sb.run([str(self._venv(repo) / "bin/python"), "-m", "pip", "list", "--format", "json", "--disable-pip-version-check"], repo)
        if not r.ok: raise RuntimeError(r.err[-300:])
        skip = {"pip", "setuptools", "wheel"}
        return [Dep(norm_name("PyPI", d["name"]), d["version"], "PyPI", True, "installed")
                for d in json.loads(r.out) if d["name"].lower() not in skip]

    def build(self, repo, sb):
        return sb.run([str(self._venv(repo) / "bin/python"), "-m", "compileall", "-q", "."], repo)

    def test_files(self, repo):
        return sorted(str(p.relative_to(repo)) for p in repo.rglob("test_*.py") if ".rvenv" not in p.parts)

    def run_tests(self, repo, sb):
        v = self._venv(repo)
        if not v.exists(): return TestReport(False)
        x = repo / ".junit.xml"
        pytest_py = sys.executable   # test runner is the orchestrator-provided pytest; app deps come from the venv
        env = {"PYTHONPATH": str(self._site(repo)) + ":" + str(repo), "PYTHONDONTWRITEBYTECODE": "1"}
        r = sb.run([pytest_py, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={x}", "--rootdir", str(repo)], repo, env=env)
        if not x.exists(): return TestReport(False, raw_tail=(r.out + r.err)[-400:])
        rep = parse_junit(x.read_text()); rep.raw_tail = r.out[-400:]; x.unlink()
        return rep

    def _site(self, repo):
        return next((self._venv(repo) / "lib").glob("python*/site-packages"))
