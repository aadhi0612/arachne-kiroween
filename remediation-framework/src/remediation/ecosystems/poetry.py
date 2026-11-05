"""Poetry adapter: poetry.lock parsing is static (so planning works without poetry); install/lock/test steps need a working `poetry`."""
from __future__ import annotations
import json, re, shutil, subprocess, sys
from pathlib import Path
from .base import Ecosystem, Dep, TestReport, parse_junit
from ..vulndb.models import norm_name


class PoetryEcosystem(Ecosystem):
    name, osv_name, pack_name = "poetry", "PyPI", "pip"
    manifest_files = ("poetry.lock",)
    maturity = "experimental (static planning verified; poetry steps need a working poetry and Python inside the project's constraint)"

    def detect(self, repo):
        return (Path(repo) / "poetry.lock").exists() and (Path(repo) / "pyproject.toml").exists()

    def missing_tool(self, sb=None):
        exe = shutil.which("poetry")
        if not exe: return "poetry not installed"
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30)
        except Exception as e:
            return f"poetry not runnable: {e}"
        return None if r.returncode == 0 and "Poetry" in r.stdout else "poetry is installed but not runnable in this environment"

    def declared_deps(self, repo):
        py = (Path(repo) / "pyproject.toml").read_text()
        re.search(r"\[tool\.poetry\.(?:dependencies|group\.\w+\.dependencies|dev-dependencies)\]\n(.*?)(?=^\[|\Z)", py, re.S | re.M)
        direct = {norm_name("PyPI", n) for blk in re.findall(r"\[tool\.poetry\.(?:dependencies|group\.\w+\.dependencies|dev-dependencies)\]\n(.*?)(?=^\[|\Z)", py, re.S | re.M)
                  for n in re.findall(r"^([\w.\-]+)\s*=", blk, re.M)}
        lock = (Path(repo) / "poetry.lock").read_text()
        return [Dep(norm_name("PyPI", n), v, "PyPI", norm_name("PyPI", n) in direct, "poetry.lock")
                for n, v in re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock)]

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "pyproject.toml"; t = p.read_text()
        n = re.sub(rf'(^{re.escape(dep.name)}\s*=\s*")[^"]+(")', rf"\g<1>{new_version}\g<2>", t, flags=re.M | re.I)
        if n == t: n = re.sub(r"(\[tool\.poetry\.dependencies\]\n)", rf'\g<1>{dep.name} = "{new_version}"\n', t, count=1)     # transitive: promote to explicit pin
        p.write_text(n)
        r = sb.run(["poetry", "lock"], repo, env={"POETRY_VIRTUALENVS_IN_PROJECT": "true"})
        if not r.ok: raise RuntimeError("poetry lock failed: " + (r.err or r.out)[-300:])
        return ["pyproject.toml", "poetry.lock"]

    _ENV = {"POETRY_VIRTUALENVS_IN_PROJECT": "true", "POETRY_NO_INTERACTION": "1"}

    def clean_install(self, repo, sb, reg_env):
        shutil.rmtree(Path(repo) / ".venv", ignore_errors=True)
        return sb.run(["poetry", "install", "--no-root"], repo, env=self._ENV)

    def installed_deps(self, repo, sb):
        code = "import importlib.metadata as m,json;print(json.dumps([[d.metadata['Name'],d.version] for d in m.distributions()]))"
        r = sb.run([str(Path(repo) / ".venv/bin/python"), "-c", code], repo)
        if not r.ok: raise RuntimeError(r.err[-300:])
        return [Dep(norm_name("PyPI", n), v, "PyPI", True, "installed") for n, v in json.loads(r.out) if norm_name("PyPI", n) not in ("pip", "setuptools", "wheel")]

    def build(self, repo, sb): return sb.run([str(Path(repo) / ".venv/bin/python"), "-m", "compileall", "-q", "."], repo)
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("test_*.py") if ".venv" not in p.parts)

    def run_tests(self, repo, sb):
        site = next((Path(repo) / ".venv/lib").glob("python*/site-packages"), None)
        if site is None: return TestReport(False)
        x = Path(repo) / ".junit.xml"
        sb.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={x}", "--rootdir", str(repo)], repo,
               env={"PYTHONPATH": f"{site}:{repo}", "PYTHONDONTWRITEBYTECODE": "1"})
        if not x.exists(): return TestReport(False)
        rep = parse_junit(x.read_text()); x.unlink(); return rep
