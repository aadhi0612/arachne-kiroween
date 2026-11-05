"""Tier-2 / Maven adapters: manifest parsing + patching + toolchain commands.

HONEST STATUS: parsing, patching and result-parsing are unit-tested against fixture files. The toolchain steps (mvn, go, cargo, composer,
bundle, dotnet) are only exercised when the binary exists; in this repo's environment none of them ran (go exists locally but is not wired
to a hermetic proxy). Without the binary every gate returns UNVERIFIABLE with that reason - never a silent pass.
"""
from __future__ import annotations
import json, re, shutil
from pathlib import Path
from .base import Ecosystem, Dep, TestReport, parse_junit


class ToolEcosystem(Ecosystem):
    tool = ""
    osv_name = ""
    pack_name = ""
    maturity = "experimental (tier 2: parser/patcher/resolver unit-tested; toolchain steps never executed here)"

    def missing_tool(self, sb=None):
        if sb is not None and hasattr(sb, "image"):      # docker sandbox: the toolchain lives in the image, not on the host
            return None if sb.image_exists() else f"toolchain image {sb.image} is not built"
        return None if shutil.which(self.tool) else f"`{self.tool}` is not installed in the sandbox image; install/build/test cannot run"

    def _run(self, sb, repo, argv, **kw): return sb.run(argv, repo, **kw)


# ---------------------------------------------------------------- Maven
class MavenEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "maven", "Maven", "maven", "mvn", ("pom.xml",)
    late_discovery = True
    maturity = "experimental (see STATUS: promoted only on a real end-to-end pass)"
    _DEP = re.compile(r"<dependency>(.*?)</dependency>", re.S)

    @staticmethod
    def _tag(block, t):
        m = re.search(rf"<{t}>\s*(.*?)\s*</{t}>", block, re.S); return m.group(1) if m else None

    def _props(self, text):
        m = re.search(r"<properties>(.*?)</properties>", text, re.S)
        return dict(re.findall(r"<([\w.\-]+)>\s*([^<]*?)\s*</\1>", m.group(1))) if m else {}

    def declared_deps(self, repo):
        text = (Path(repo) / "pom.xml").read_text(); props = self._props(text); out = []
        body = re.sub(r"<dependencyManagement>.*?</dependencyManagement>", "", text, flags=re.S)
        for b in self._DEP.findall(body):
            g, a, v = self._tag(b, "groupId"), self._tag(b, "artifactId"), self._tag(b, "version")
            if not (g and a and v): continue
            v = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
            if "${" in v: continue                   # unresolved (parent-managed) version: not claimed
            out.append(Dep(f"{g}:{a}", v, "Maven", True, "pom.xml"))
        return out

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "pom.xml"; text = p.read_text(); g, a = dep.name.split(":")
        def fix(m):
            b = m.group(0)
            if self._tag(b, "groupId") == g and self._tag(b, "artifactId") == a:
                v = self._tag(b, "version") or ""
                pm = re.fullmatch(r"\$\{([^}]+)\}", v)
                if pm:    # version lives in a property: change the property
                    text_props[pm.group(1)] = new_version; return b
                return re.sub(r"(<version>\s*)[^<]*?(\s*</version>)", rf"\g<1>{new_version}\g<2>", b, count=1, flags=re.S)
            return b
        text_props: dict = {}
        new = self._DEP.sub(fix, text)
        for k, v in text_props.items(): new = re.sub(rf"(<{re.escape(k)}>)[^<]*(</{re.escape(k)}>)", rf"\g<1>{v}\g<2>", new)
        if new == text:       # transitive: pin through dependencyManagement (override mechanic)
            entry = f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{new_version}</version></dependency>"
            if "<dependencyManagement>" in new: new = new.replace("</dependencies>", entry + "</dependencies>", 1)
            else: new = new.replace("</project>", f"<dependencyManagement><dependencies>{entry}</dependencies></dependencyManagement></project>")
        p.write_text(new); return ["pom.xml"]

    def _mvn(self, repo, reg_env, goals):
        s = Path(repo) / ".mvn-settings.xml"
        url = (reg_env or {}).get("REGISTRY_URL", "").rstrip("/")
        px = (reg_env or {}).get("PROXY_URL")
        proxies = ""
        if px:       # maven-resolver's HTTP transport ignores JVM proxy properties: the proxy must be in settings.xml
            h, pt = px.split("//")[1].rsplit(":", 1)
            proxies = "<proxies>" + "".join(f"<proxy><id>p-{pr}</id><active>true</active><protocol>{pr}</protocol><host>{h}</host><port>{pt}</port></proxy>" for pr in ("http", "https")) + "</proxies>"
        if url.endswith("/maven2") or not url:            # real Maven Central is the default repository: no extra repository entry
            s.write_text(f"<settings>{proxies}</settings>")
            return ["mvn", "-B", "-q", "-s", str(s), f"-Dmaven.repo.local={Path(repo) / '.m2-clean'}", *goals]
        base = url + "/maven"
        s.write_text(f'<settings>{proxies}<profiles><profile><id>m</id><repositories><repository><id>mirror</id><url>{base}</url></repository></repositories></profile></profiles><activeProfiles><activeProfile>m</activeProfile></activeProfiles></settings>')
        return ["mvn", "-B", "-q", "-s", str(s), f"-Dmaven.repo.local={Path(repo) / '.m2-clean'}", *goals]

    def clean_install(self, repo, sb, reg_env):
        shutil.rmtree(Path(repo) / ".m2-clean", ignore_errors=True)       # clean-room: empty local repository
        self._reg = reg_env
        return sb.run(self._mvn(repo, reg_env, ["dependency:resolve"]), repo)

    def installed_deps(self, repo, sb):
        out = Path(repo) / ".deps.txt"
        r = sb.run(self._mvn(repo, getattr(self, "_reg", {}), ["dependency:list", f"-DoutputFile={out}", "-DappendOutput=false"]), repo)
        if not r.ok: raise RuntimeError(r.err[-300:])
        return self.parse_dependency_list(out.read_text())

    @staticmethod
    def parse_dependency_list(text):
        deps = []
        for line in text.splitlines():
            m = re.match(r"^\s+([\w.\-]+):([\w.\-]+):([\w\-]+):(?:[\w\-]+:)?([\w.\-]+):(\w+)", line)
            if m: deps.append(Dep(f"{m.group(1)}:{m.group(2)}", m.group(4), "Maven", True, "installed"))
        return deps

    def build(self, repo, sb): return sb.run(self._mvn(repo, getattr(self, "_reg", {}), ["compile"]), repo)

    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*Test.java"))

    def run_tests(self, repo, sb):
        sb.run(self._mvn(repo, getattr(self, "_reg", {}), ["test"]), repo)
        reports = list(Path(repo).glob("target/surefire-reports/TEST-*.xml"))
        if not reports: return TestReport(False)
        rep = TestReport(True)
        for x in reports:
            r = parse_junit(x.read_text()); rep.passed += r.passed; rep.failed += r.failed; rep.skipped += r.skipped
        return rep


# ---------------------------------------------------------------- Go
class GoEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "go", "Go", "go", "go", ("go.mod",)
    _REQ = re.compile(r"^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.\-+]+)(\s*//\s*indirect)?\s*$")

    def declared_deps(self, repo):
        out, inblock = [], False
        for line in (Path(repo) / "go.mod").read_text().splitlines():
            s = line.strip()
            if s.startswith("require ("): inblock = True; continue
            if inblock and s == ")": inblock = False; continue
            if inblock or s.startswith("require "):
                m = self._REQ.match(line)
                if m: out.append(Dep(m.group(1), m.group(2), "Go", not m.group(3), "go.mod"))
        return out

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "go.mod"; text = p.read_text()
        new = re.sub(rf"({re.escape(dep.name)}\s+)v[\w.\-+]+", rf"\g<1>{new_version}", text)
        if new == text: raise ValueError(f"{dep.name} not in go.mod")
        p.write_text(new)
        r = sb.run(["go", "mod", "tidy"], repo, env=self._go_env(repo, registry_env))
        if not r.ok: raise RuntimeError("go mod tidy failed: " + (r.err or r.out)[-300:])
        return ["go.mod", "go.sum"] if (Path(repo) / "go.sum").exists() else ["go.mod"]

    @staticmethod
    def _go_env(repo, reg_env):
        url = reg_env.get("REGISTRY_URL", "").rstrip("/")
        real = "proxy.golang.org" in url
        env = {"GOPROXY": url if (real or "goproxy" in url) else url + "/goproxy", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local",
               "GOMODCACHE": str(Path(repo) / ".gomodcache")}
        if not real: env["GONOSUMDB"] = "*"            # hermetic mirror has no checksum database; the real proxy path keeps sum.golang.org verification
        return env

    def clean_install(self, repo, sb, reg_env):
        self._env = self._go_env(repo, reg_env)
        shutil.rmtree(Path(repo) / ".gomodcache", ignore_errors=True)
        return sb.run(["go", "mod", "download"], repo, env=self._env)

    def installed_deps(self, repo, sb):
        r = sb.run(["go", "list", "-m", "all"], repo, env=getattr(self, "_env", {}))
        if not r.ok: raise RuntimeError(r.err[-300:])
        return [Dep(l.split()[0], l.split()[1], "Go", True, "installed") for l in r.out.splitlines()[1:] if len(l.split()) >= 2]

    def build(self, repo, sb): return sb.run(["go", "build", "./..."], repo, env=getattr(self, "_env", {}))
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*_test.go"))

    @staticmethod
    def parse_test_json(text) -> TestReport:
        rep = TestReport(True)
        for line in text.splitlines():
            try: e = json.loads(line)
            except ValueError: continue
            if e.get("Test") and e.get("Action") in ("pass", "fail", "skip"):
                {"pass": rep.passed, "fail": rep.failed, "skip": rep.skipped}[e["Action"]].append(f"{e.get('Package')}::{e['Test']}")
        return rep

    def run_tests(self, repo, sb):
        r = sb.run(["go", "test", "-json", "./..."], repo, env=getattr(self, "_env", {}))
        rep = self.parse_test_json(r.out); rep.raw_tail = r.err[-300:]; return rep


# ---------------------------------------------------------------- Cargo
class CargoEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "cargo", "crates.io", "cargo", "cargo", ("Cargo.toml",)
    maturity = "experimental (parser/patcher unit-tested; Rust is untested with agents; cargo never executed here)"

    def _direct(self, repo):
        text = (Path(repo) / "Cargo.toml").read_text(); names = set()
        for sec in re.findall(r"^\[(?:dev-|build-)?dependencies\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M):
            names |= set(re.findall(r"^([\w\-]+)\s*=", sec, re.M))
        return names

    def declared_deps(self, repo):
        lock = Path(repo) / "Cargo.lock"; direct = self._direct(repo)
        if not lock.exists():       # manifest-only repo: take the declared (usually exact, `=x.y.z`) versions; transitive ones are discovered after `cargo generate-lockfile`
            text = (Path(repo) / "Cargo.toml").read_text(); out = []
            for sec in re.findall(r"^\[(?:dev-|build-)?dependencies\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M):
                for n, v in re.findall(r'^([\w\-]+)\s*=\s*"[\^~=]?([\d][^"]*)"', sec, re.M) + re.findall(r'^([\w\-]+)\s*=\s*\{[^}]*version\s*=\s*"[\^~=]?([\d][^"]*)"', sec, re.M):
                    out.append(Dep(n, v, "crates.io", True, "Cargo.toml"))
            return out
        me = re.search(r'^\[package\]\n(?:.*\n)*?name\s*=\s*"([^"]+)"', (Path(repo) / "Cargo.toml").read_text(), re.M)
        return [Dep(n, v, "crates.io", n in direct, "Cargo.lock")
                for n, v in re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock.read_text()) if not (me and n == me.group(1))]

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "Cargo.toml"; t = p.read_text()
        n = re.sub(rf'(^{re.escape(dep.name)}\s*=\s*")[^"]+(")', rf"\g<1>={new_version}\g<2>", t, flags=re.M)
        n = re.sub(rf'(^{re.escape(dep.name)}\s*=\s*\{{[^}}]*version\s*=\s*")[^"]+(")', rf"\g<1>={new_version}\g<2>", n, flags=re.M)
        p.write_text(n)                   # transitive deps: Cargo.toml is untouched, the lockfile is moved precisely
        r = sb.run(["cargo", "update", "-p", dep.name, "--precise", new_version], repo)
        if not r.ok: raise RuntimeError("cargo update failed: " + (r.err or r.out)[-300:])
        return ["Cargo.toml", "Cargo.lock"] if n != t else ["Cargo.lock"]

    late_discovery = True

    def clean_install(self, repo, sb, reg_env):
        if not (Path(repo) / "Cargo.lock").exists():     # no lockfile in the repo: resolve once (recorded in the evidence summary as unlocked)
            r = sb.run(["cargo", "generate-lockfile"], repo)
            if not r.ok: return r
        return sb.run(["cargo", "fetch", "--locked"], repo)
    def installed_deps(self, repo, sb): return self.declared_deps(repo)       # lock is the resolved truth; honest limitation
    def build(self, repo, sb): return sb.run(["cargo", "build", "--locked"], repo)
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*.rs") if "test" in p.name)

    def run_tests(self, repo, sb):
        r = sb.run(["cargo", "test", "--locked"], repo); rep = TestReport(True)
        for name, res in re.findall(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", r.out, re.M):
            {"ok": rep.passed, "FAILED": rep.failed, "ignored": rep.skipped}[res].append(name)
        return rep


# ---------------------------------------------------------------- Composer
class ComposerEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "composer", "Packagist", "composer", "composer", ("composer.json",)
    maturity = "experimental (parser/patcher unit-tested; PHP untested with agents; composer never executed here)"

    def declared_deps(self, repo):
        pj = json.loads((Path(repo) / "composer.json").read_text()); direct = {**pj.get("require", {}), **pj.get("require-dev", {})}
        lock = Path(repo) / "composer.lock"
        if not lock.exists(): return []
        d = json.loads(lock.read_text())
        return [Dep(p["name"], p["version"].lstrip("v"), "Packagist", p["name"] in direct, "composer.lock") for p in d.get("packages", []) + d.get("packages-dev", [])]

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "composer.json"; pj = json.loads(p.read_text())
        for sec in ("require", "require-dev"):
            if dep.name in pj.get(sec, {}): pj[sec][dep.name] = new_version
        if dep.name not in {**pj.get("require", {}), **pj.get("require-dev", {})}: pj.setdefault("require", {})[dep.name] = new_version   # transitive: promote to explicit pin
        p.write_text(json.dumps(pj, indent=4) + "\n")
        r = sb.run(["composer", "update", dep.name, "--no-scripts", "--no-interaction", "--with-dependencies"], repo)
        if not r.ok: raise RuntimeError("composer update failed: " + (r.err or r.out)[-300:])
        return ["composer.json", "composer.lock"]

    def clean_install(self, repo, sb, reg_env):
        shutil.rmtree(Path(repo) / "vendor", ignore_errors=True)
        return sb.run(["composer", "install", "--no-scripts", "--no-interaction", "--prefer-dist"], repo)
    def installed_deps(self, repo, sb): return self.declared_deps(repo)
    def build(self, repo, sb): return sb.run(["composer", "validate", "--no-check-publish"], repo)
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*Test.php") if "vendor" not in p.parts)

    def run_tests(self, repo, sb):
        x = Path(repo) / ".junit.xml"
        sb.run(["vendor/bin/phpunit", f"--log-junit={x}"], repo)
        if not x.exists(): return TestReport(False)
        return parse_junit(x.read_text())


# ---------------------------------------------------------------- Bundler
class BundlerEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "bundler", "RubyGems", "bundler", "bundle", ("Gemfile",)
    maturity = "experimental (parser/patcher unit-tested; bundler never executed here)"

    def declared_deps(self, repo):
        lock = Path(repo) / "Gemfile.lock"
        if not lock.exists(): return []
        direct = set(re.findall(r"^\s*gem\s+['\"]([^'\"]+)['\"]", (Path(repo) / "Gemfile").read_text(), re.M))
        specs = re.search(r"^  specs:\n(.*?)(?=^\S|\Z)", lock.read_text(), re.S | re.M)
        return [Dep(n, v, "RubyGems", n in direct, "Gemfile.lock") for n, v in re.findall(r"^    ([\w.\-]+) \(([\w.\-]+)\)$", specs.group(1), re.M)] if specs else []

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = Path(repo) / "Gemfile"; t = p.read_text()
        n = re.sub(rf"(^\s*gem\s+['\"]{re.escape(dep.name)}['\"])(\s*,\s*['\"][^'\"]*['\"])?", rf"\g<1>, '= {new_version}'", t, flags=re.M)
        if n == t: n = t.rstrip("\n") + f"\ngem '{dep.name}', '= {new_version}'   # transitive pin\n"
        p.write_text(n)
        r = sb.run(["bundle", "update", dep.name, "--conservative"], repo, env={"BUNDLE_PATH": str(Path(repo) / ".bundle-clean")})
        if not r.ok: raise RuntimeError("bundle update failed: " + (r.err or r.out)[-300:])
        return ["Gemfile", "Gemfile.lock"]

    def clean_install(self, repo, sb, reg_env):
        env = {"BUNDLE_PATH": str(Path(repo) / ".bundle-clean")}
        if (Path(repo) / "Gemfile.lock").exists(): env["BUNDLE_FROZEN"] = "true"
        shutil.rmtree(Path(repo) / ".bundle-clean", ignore_errors=True)
        self._env = env
        return sb.run(["bundle", "install"], repo, env=env)
    def installed_deps(self, repo, sb): return self.declared_deps(repo)
    def build(self, repo, sb): return sb.run(["bundle", "check"], repo, env=getattr(self, "_env", {}))
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*_spec.rb"))

    @staticmethod
    def parse_minitest(text) -> TestReport:
        """minitest verbose lines: 'FooTest#test_bar = 0.00 s = .' (. pass, F fail, E error, S skip)."""
        rep = TestReport(True)
        for name, res in re.findall(r"^(\S+#\S+) = [\d.]+ s = ([.FES])", text, re.M):
            {".": rep.passed, "F": rep.failed, "E": rep.failed, "S": rep.skipped}[res].append(name)
        return rep

    def run_tests(self, repo, sb):
        env = getattr(self, "_env", {})
        if list(Path(repo).glob("test/**/*_test.rb")):
            r = sb.run(["bundle", "exec", "ruby", "-Ilib", "-Itest", "-e", 'Dir["test/**/*_test.rb"].sort.each { |f| require "./#{f}" }', "--", "-v"], repo, env=env)
            rep = self.parse_minitest(r.out); rep.raw_tail = (r.out + r.err)[-300:]; return rep
        x = Path(repo) / ".junit.xml"
        sb.run(["bundle", "exec", "rspec", "--format", "RspecJunitFormatter", "--out", str(x)], repo, env=env)
        return parse_junit(x.read_text()) if x.exists() else TestReport(False)


# ---------------------------------------------------------------- NuGet
class NuGetEcosystem(ToolEcosystem):
    name, osv_name, pack_name, tool, manifest_files = "nuget", "NuGet", "nuget", "dotnet", ("global.json",)
    late_discovery = True
    maturity = "experimental (parser/patcher unit-tested; dotnet never executed here)"
    _REF = re.compile(r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"')

    def detect(self, repo): return any(Path(repo).glob("*.csproj"))
    def _proj(self, repo): return next(Path(repo).glob("*.csproj"))

    def declared_deps(self, repo): return [Dep(n, v, "NuGet", True, self._proj(repo).name) for n, v in self._REF.findall(self._proj(repo).read_text())]

    def apply_version(self, repo, dep, new_version, sb, registry_env):
        p = self._proj(repo); t = p.read_text()
        n = re.sub(rf'(<PackageReference\s+Include="{re.escape(dep.name)}"\s+Version=")[^"]+(")', rf"\g<1>{new_version}\g<2>", t)
        if n == t: n = t.replace("</Project>", f'  <ItemGroup><PackageReference Include="{dep.name}" Version="{new_version}" /></ItemGroup>\n</Project>')   # transitive pin
        p.write_text(n); return [p.name]

    def clean_install(self, repo, sb, reg_env): return sb.run(["dotnet", "restore", "--force", "--no-cache"], repo)

    def installed_deps(self, repo, sb):
        r = sb.run(["dotnet", "list", "package", "--include-transitive", "--format", "json"], repo)
        if not r.ok: raise RuntimeError(r.err[-300:])
        out = []
        try: doc = json.loads(r.out[r.out.index("{"): r.out.rindex("}") + 1])        # vulnerability warnings can precede the JSON
        except ValueError: raise RuntimeError("dotnet list package: no JSON in output")
        for pr in doc.get("projects", []):
            for fw in pr.get("frameworks", []):
                for k in ("topLevelPackages", "transitivePackages"):
                    out += [Dep(p["id"], p["resolvedVersion"], "NuGet", k == "topLevelPackages", "installed") for p in fw.get(k, [])]
        return out

    def build(self, repo, sb): return sb.run(["dotnet", "build", "--no-restore"], repo)
    def test_files(self, repo): return sorted(str(p.relative_to(repo)) for p in Path(repo).rglob("*Tests.cs"))

    @staticmethod
    def parse_trx(text) -> TestReport:
        rep = TestReport(True)
        for name, outcome in re.findall(r'<UnitTestResult[^>]*testName="([^"]+)"[^>]*outcome="(\w+)"', text):
            {"Passed": rep.passed, "Failed": rep.failed}.get(outcome, rep.skipped).append(name)
        return rep

    def run_tests(self, repo, sb):
        sb.run(["dotnet", "test", "--no-restore", "--logger", "trx;LogFileName=r.trx", "--results-directory", str(Path(repo) / ".trx")], repo, env={"DOTNET_ROLL_FORWARD": "Major"})
        f = next((Path(repo) / ".trx").glob("*.trx"), None)
        return self.parse_trx(f.read_text()) if f else TestReport(False)
