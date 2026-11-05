from __future__ import annotations
import json, shutil
from .base import Ecosystem, Dep, parse_tap

NPM_FLAGS = ["--no-audit", "--no-fund", "--ignore-scripts", "--replace-registry-host=always"]


class NpmEcosystem(Ecosystem):
    name = "npm"
    osv_name = "npm"
    pack_name = "npm"
    cmd = ["npm"]
    manifest_files = ("package.json",)

    def _lock(self, repo): return json.loads((repo / "package-lock.json").read_text())

    def declared_deps(self, repo):
        pj = json.loads((repo / "package.json").read_text())
        direct = {**pj.get("dependencies", {}), **pj.get("devDependencies", {})}
        out = []
        lock = repo / "package-lock.json"
        if lock.exists():
            for path, meta in self._lock(repo).get("packages", {}).items():
                if not path.startswith("node_modules/"): continue
                name = path.split("node_modules/")[-1]
                out.append(Dep(name.lower(), meta["version"], "npm", name in direct and path.count("node_modules/") == 1, "package-lock.json"))
        else:
            out = [Dep(n.lower(), v.lstrip("^~="), "npm", True, "package.json") for n, v in direct.items()]
        return out

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = repo / "package.json"; pj = json.loads(p.read_text())
        if dep.direct:
            for sec in ("dependencies", "devDependencies"):
                if dep.name in pj.get(sec, {}): pj[sec][dep.name] = new_version
        else:      # override mechanic for transitive deps
            pj.setdefault("overrides", {})[dep.name] = new_version
        p.write_text(json.dumps(pj, indent=2) + "\n")
        reg = registry_env["REGISTRY_URL"]
        r = sb.run([*self.cmd, "install", "--package-lock-only", "--registry", reg, *NPM_FLAGS], repo)
        if not r.ok: raise RuntimeError("lockfile update failed: " + r.err[-300:])
        return ["package.json", "package-lock.json"]

    def clean_install(self, repo, sb, registry_env):
        nm = repo / "node_modules"
        if nm.exists(): shutil.rmtree(nm)
        return sb.run([*self.cmd, "ci", "--registry", registry_env["REGISTRY_URL"], *NPM_FLAGS], repo)

    def installed_deps(self, repo, sb):
        r = sb.run([*self.cmd, "ls", "--all", "--json", "--long=false"], repo)
        try: tree = json.loads(r.out)
        except Exception: raise RuntimeError("npm ls output unparsable: " + r.err[-200:])
        out = {}
        def walk(deps, top):
            for n, m in (deps or {}).items():
                if "version" in m: out[(n.lower(), m["version"])] = Dep(n.lower(), m["version"], "npm", top, "installed")
                walk(m.get("dependencies"), False)
        walk(tree.get("dependencies"), True)
        return list(out.values())

    def build(self, repo, sb):
        return sb.run([*self.cmd, "run", "build", "--if-present"], repo)

    def test_files(self, repo):
        return sorted(str(p.relative_to(repo)) for p in repo.rglob("*.test.js") if "node_modules" not in p.parts)

    def run_tests(self, repo, sb):
        r = sb.run(["node", "--test", "--test-reporter=tap"], repo)
        rep = parse_tap(r.out)
        if not rep.passed and not rep.failed and not rep.skipped:
            rep.ran = r.code == 0 and "no test" not in r.out.lower()
        if not r.ok and not rep.failed and rep.total == 0: rep.ran = False
        return rep
