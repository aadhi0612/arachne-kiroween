from __future__ import annotations
import json, re, shutil, sys
from pathlib import Path
from packaging.requirements import InvalidRequirement, Requirement
from .base import Ecosystem, Dep, TestReport, parse_junit
from ..vulndb.models import norm_name

LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)\s*(#.*)?$")
CONFLICT = re.compile(r"^[ \t]+(\S+) (\S+) depends on (.+)$", re.M)


class PipEcosystem(Ecosystem):
    name = "pip"
    osv_name = "PyPI"
    pack_name = "pip"
    manifest_files = ("requirements.txt",)
    lock_note = "requirements.txt with exact == pins is treated as the lockfile (no hashes in Phase 1)."

    def _req_files(self, repo):
        return sorted(f.name for f in Path(repo).glob("requirements*.txt"))

    def declared_deps(self, repo):
        """All pinned `name==ver` lines across requirements*.txt. With a requirements.in (pip-compile) only names listed there are direct."""
        repo = Path(repo); direct_names = None
        if (repo / "requirements.in").exists():
            direct_names = {norm_name("PyPI", re.split(r"[<>=!~\[ ;]", l.strip(), 1)[0]) for l in (repo / "requirements.in").read_text().splitlines()
                            if l.strip() and not l.startswith(("#", "-"))}
        out = []
        for fn in self._req_files(repo):
            for l in (repo / fn).read_text().splitlines():
                m = LINE.match(l)
                if m:
                    n = norm_name("PyPI", m.group(1))
                    out.append(Dep(n, m.group(2), "PyPI", direct_names is None or n in direct_names, fn))
        return out

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        repo = Path(repo); changed = []
        for fn in self._req_files(repo):
            p = repo / fn; lines = p.read_text().splitlines(); hit = False
            for i, l in enumerate(lines):
                m = LINE.match(l)
                if m and norm_name("PyPI", m.group(1)) == dep.name:
                    lines[i] = f"{m.group(1)}=={new_version}"; hit = True
            if hit: p.write_text("\n".join(lines) + "\n"); changed.append(fn)
        if not changed:       # not pinned anywhere: append an exact pin (override mechanic)
            p = repo / "requirements.txt"; p.write_text(p.read_text().rstrip("\n") + f"\n{dep.name}=={new_version}\n"); changed.append("requirements.txt")
        return changed

    def install_conflicts(self, output: str) -> list[dict]:
        """The requirements pip names as unsatisfiable ("<pkg> <ver> depends on <requirement>" lines)."""
        out = []
        for m in CONFLICT.finditer(output.partition("The conflict is caused by:")[2]):
            try: req = Requirement(m.group(3).strip())
            except InvalidRequirement: continue
            out.append({"by": f"{m.group(1)} {m.group(2)}", "name": norm_name("PyPI", req.name), "spec": str(req.specifier)})
        return out

    def _venv(self, repo): return repo / ".rvenv"

    def clean_install(self, repo, sb, registry_env):
        v = self._venv(repo)
        if v.exists(): shutil.rmtree(v)
        r = sb.run([sys.executable, "-m", "venv", str(v)], repo)
        if not r.ok: return r
        index = registry_env["REGISTRY_URL"].rstrip("/") + "/simple/"
        return sb.run([str(v / "bin/python"), "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check",
                       "--index-url", index, *sum((["-r", f] for f in self._req_files(repo)), [])], repo)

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
