"""Yarn classic (v1) adapter: yarn.lock parsing, `resolutions` for transitive pins, installed tree read from node_modules (independent of the lock)."""
from __future__ import annotations
import json, os, re, shutil, subprocess
from pathlib import Path
from .npm import NpmEcosystem
from .base import Dep


class YarnEcosystem(NpmEcosystem):
    name = "yarn"
    pack_name = "npm"
    manifest_files = ("yarn.lock",)
    maturity = "stable (yarn classic 1.x; verified only with the pinned yarn 1.22 installed under .work/tools)"

    def __init__(self):
        self.bin = os.environ.get("YARN_BIN", "yarn"); self.cmd = [self.bin]; self.test_cmd = ["npm"]

    def detect(self, repo):
        return (Path(repo) / "yarn.lock").exists() and (Path(repo) / "package.json").exists()

    def missing_tool(self, sb=None):
        exe = shutil.which(self.bin)
        if not exe: return "yarn not installed"
        try:
            v = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
        except Exception as e:
            return f"yarn not runnable: {e}"
        return None if v.startswith("1.") else f"`{self.bin}` is not Yarn classic 1.x (reports {v!r}); set YARN_BIN"

    def declared_deps(self, repo):
        pj = json.loads((Path(repo) / "package.json").read_text())
        direct = set({**pj.get("dependencies", {}), **pj.get("devDependencies", {})})
        out, seen = [], set()
        for block in re.split(r"\n\n+", (Path(repo) / "yarn.lock").read_text()):
            lines = [l for l in block.splitlines() if l and not l.startswith("#")]
            if not lines or not lines[0].endswith(":"): continue
            names = {re.sub(r'^"?(.+?)@[^@]+"?$', r"\1", k.strip().strip('"')) for k in lines[0][:-1].split(",")}
            v = next((re.match(r'\s+version "(.+)"', l).group(1) for l in lines if l.startswith("  version ")), None)
            for n in names:
                if v and (n, v) not in seen:
                    seen.add((n, v)); out.append(Dep(n.lower(), v, "npm", n in direct, "yarn.lock"))
        return out

    def _env(self, reg_env): return {"YARN_REGISTRY": reg_env["REGISTRY_URL"], "npm_config_registry": reg_env["REGISTRY_URL"]}

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "package.json"; pj = json.loads(p.read_text())
        if dep.direct:
            for sec in ("dependencies", "devDependencies"):
                if dep.name in pj.get(sec, {}): pj[sec][dep.name] = new_version
        else:
            pj.setdefault("resolutions", {})[dep.name] = new_version       # override mechanic for yarn classic
        p.write_text(json.dumps(pj, indent=2) + "\n")
        r = sb.run([*self.cmd, "install", "--ignore-scripts", "--non-interactive"], repo, env=self._env(registry_env))
        if not r.ok: raise RuntimeError("yarn lockfile update failed: " + (r.err or r.out)[-300:])
        return ["package.json", "yarn.lock"]

    def clean_install(self, repo, sb, reg_env):
        shutil.rmtree(Path(repo) / "node_modules", ignore_errors=True)
        return sb.run([*self.cmd, "install", "--frozen-lockfile", "--ignore-scripts", "--non-interactive"], repo, env=self._env(reg_env))

    def installed_deps(self, repo, sb):
        """Independent of yarn.lock: read what is actually on disk."""
        out = {}
        for pj in (Path(repo) / "node_modules").rglob("package.json"):
            try: d = json.loads(pj.read_text())
            except ValueError: continue
            if d.get("name") and d.get("version"): out[(d["name"].lower(), d["version"])] = Dep(d["name"].lower(), d["version"], "npm", False, "installed")
        return list(out.values())

    def build(self, repo, sb): return sb.run(["npm", "run", "build", "--if-present"], repo)
