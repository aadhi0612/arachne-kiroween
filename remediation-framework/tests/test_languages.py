"""Language adapters beyond pip/npm: parsing, patching, registries, resolver, unverifiable-when-toolchain-absent.
NOTE: none of the mvn/go/cargo/composer/bundle/dotnet toolchain steps are executed here."""
import json, shutil, httpx, pytest, datetime as dt
from remediation import ecosystems as E
from remediation.ecosystems.others import MavenEcosystem, GoEcosystem, CargoEcosystem, ComposerEcosystem, BundlerEcosystem, NuGetEcosystem
from remediation import registry as RG
from remediation.resolver import resolve, Policy
from remediation.registry import VersionInfo
from remediation.pipeline import run, Strategy
from remediation.vulndb.store import VulnStore
from remediation import versions as V
from conftest import REPOS, KB

CASES = [("java-maven", "maven", "Maven", "com.acme:acme-lib", "1.0.0"), ("go-mod", "go", "Go", "example.com/acme/lib", "v1.0.0"),
         ("cargo-app", "cargo", "crates.io", "acme-lib", "1.0.0"), ("composer-app", "composer", "Packagist", "acme/lib", "1.0.0"),
         ("bundler-app", "bundler", "RubyGems", "acme-lib", "1.0.0"), ("nuget-app", "nuget", "NuGet", "Acme.Lib", "1.0.0")]
FIXED = {"Go": "v1.0.1"}
D = lambda s: dt.datetime.fromisoformat(s + "T00:00:00+00:00")


@pytest.mark.parametrize("repo,eco,osv,name,ver", CASES)
def test_detect_declared_and_vulnerable(repo, eco, osv, name, ver):
    e = E.detect(REPOS / repo); assert e.name == eco
    deps = {d.name: d.version for d in e.declared_deps(REPOS / repo)}
    assert deps[name] == ver
    m = VulnStore.load(KB).lookup(osv, name, ver)
    assert m and m[0].fixed_versions == [FIXED.get(osv, "1.0.1")]


@pytest.mark.parametrize("repo,eco,osv,name,ver", CASES)
def test_patch_changes_only_the_target_and_resolver_picks_lowest_safe(repo, eco, osv, name, ver, tmp_path):
    shutil.copytree(REPOS / repo, tmp_path / "r"); e = E.REGISTRY[eco]
    dep = next(d for d in e.declared_deps(tmp_path / "r") if d.name == name)
    fixed = FIXED.get(osv, "1.0.1")
    infos = [VersionInfo(ver, D("2023-01-01")), VersionInfo(fixed, D("2023-02-01")), VersionInfo(fixed.replace("1.0.1", "2.0.0"), D("2024-01-01"))]
    r = resolve(VulnStore.load(KB), osv, name, ver, infos, Policy())
    assert (r.status, r.chosen, r.major_bump) == ("fix_found", fixed, False)
    from remediation.sandbox import Result
    class Rec:
        calls = []
        def run(self, argv, cwd, env=None, timeout=None): self.calls.append(argv[:2]); return Result(0, "", "")
    changed = e.apply_version(tmp_path / "r", dep, fixed, Rec(), {"REGISTRY_URL": "http://x"})
    assert changed
    if eco not in ("cargo", "composer", "bundler"):      # those declare via lockfile, which only the toolchain rewrites
        assert {d.name: d.version for d in e.declared_deps(tmp_path / "r")}[name] == fixed
    else:
        manifest = {"cargo": "Cargo.toml", "composer": "composer.json", "bundler": "Gemfile"}[eco]
        assert fixed in (tmp_path / "r" / manifest).read_text()


def test_maven_property_version_is_patched_in_properties_and_transitive_uses_dependency_management(tmp_path):
    shutil.copytree(REPOS / "java-maven", tmp_path / "r"); e = MavenEcosystem()
    e.apply_version(tmp_path / "r", next(d for d in e.declared_deps(tmp_path / "r") if d.name == "com.acme:acme-lib"), "1.0.1", None, {})
    t = (tmp_path / "r/pom.xml").read_text()
    assert "<acme.version>1.0.1</acme.version>" in t and "${acme.version}" in t and "4.13.2" in t
    from remediation.ecosystems.base import Dep
    e.apply_version(tmp_path / "r", Dep("org.x:transitive", "1.0", "Maven", False), "1.1", None, {})
    assert "<dependencyManagement>" in (tmp_path / "r/pom.xml").read_text()


def test_maven_dependency_list_parser_and_test_report_parsers():
    out = "\nThe following files have been resolved:\n   com.acme:acme-lib:jar:1.0.1:compile\n   junit:junit:jar:4.13.2:test\n   org.hamcrest:hamcrest-core:jar:sources:1.3:test\n"
    assert [(d.name, d.version) for d in MavenEcosystem.parse_dependency_list(out)][:2] == [("com.acme:acme-lib", "1.0.1"), ("junit:junit", "4.13.2")]
    j = GoEcosystem.parse_test_json('{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"fail","Package":"p","Test":"TestB"}\n{"Action":"skip","Package":"p","Test":"TestC"}\nnoise\n')
    assert (len(j.passed), len(j.failed), len(j.skipped)) == (1, 1, 1)
    t = NuGetEcosystem.parse_trx('<UnitTestResult executionId="1" testName="A" outcome="Passed"/><UnitTestResult testName="B" outcome="Failed"/>')
    assert (t.passed, t.failed) == (["A"], ["B"])


@pytest.mark.parametrize("repo,eco", [(c[0], c[1]) for c in CASES])
def test_missing_toolchain_is_unverifiable_never_a_pass(repo, eco, ctx, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n: None)
    class Stub:
        def versions(self, e, n): return [VersionInfo(v, D("2023-01-01")) for v in ("1.0.0", "v1.0.0", "1.0.1", "v1.0.1")]
    ctx.registry = Stub()
    ev = run(REPOS / repo, ctx, Strategy())
    assert ev["outcome"] == "unverifiable" and ev["gates"][0]["status"] == "unverifiable"
    assert "not installed" in ev["gates"][0]["detail"]["reason"] and not ev.get("diff")


# ---- registries with canned responses (shapes only; not recorded from the live services)
def mk(handler): return httpx.Client(transport=httpx.MockTransport(handler))


def test_registry_clients_parse_their_formats():
    maven = RG.MavenMetadataClient("http://r", mk(lambda r: httpx.Response(200, text="<metadata><versioning><versions><version>2.14.1</version><version>2.15.0</version></versions></versioning></metadata>")))
    assert [v.version for v in maven.versions("Maven", "org.apache.logging.log4j:log4j-core")] == ["2.14.1", "2.15.0"]
    def goh(r):
        if r.url.path.endswith("/@v/list"): return httpx.Response(200, text="v1.0.0\nv1.0.1\n")
        return httpx.Response(200, json={"Version": "x", "Time": "2023-01-01T00:00:00Z"})
    assert RG.GoProxyClient("http://r", mk(goh)).versions("Go", "github.com/Foo/bar")[1].published_at.year == 2023
    assert RG.GoProxyClient.escape("github.com/Foo/Bar") == "github.com/!foo/!bar"
    crates = RG.CratesClient("http://r", mk(lambda r: httpx.Response(200, json={"versions": [{"num": "1.0.0", "created_at": "2023-01-01T00:00:00Z", "yanked": False}, {"num": "1.0.1", "created_at": "2023-01-02T00:00:00Z", "yanked": True}]})))
    assert [v.yanked for v in crates.versions("crates.io", "x")] == [False, True]
    pk = RG.PackagistClient("http://r", mk(lambda r: httpx.Response(200, json={"packages": {"a/b": [{"version": "v1.0.1", "time": "2023-01-01T00:00:00+00:00"}, {"version": "dev-main"}]}})))
    assert [v.version for v in pk.versions("Packagist", "a/b")] == ["1.0.1"]
    gem = RG.RubyGemsClient("http://r", mk(lambda r: httpx.Response(200, json=[{"number": "1.0.1", "created_at": "2023-01-01T00:00:00Z", "prerelease": False}, {"number": "2.0.0.pre", "prerelease": True}])))
    assert [v.version for v in gem.versions("RubyGems", "x")] == ["1.0.1"]
    nu = RG.NuGetClient("http://r", mk(lambda r: httpx.Response(200, json={"versions": ["1.0.0", "1.0.1"]})))
    assert [v.version for v in nu.versions("NuGet", "Acme.Lib")] == ["1.0.0", "1.0.1"]
    assert isinstance(RG.registry_for("Maven"), RG.MavenMetadataClient)


def test_cooldown_not_enforceable_is_recorded_when_registry_has_no_publish_time():
    r = resolve(VulnStore.load(KB), "NuGet", "Acme.Lib", "1.0.0", [VersionInfo("1.0.0", None), VersionInfo("1.0.1", None)], Policy())
    assert r.chosen == "1.0.1" and any("cooldown not enforced" in n for n in r.notes)


def test_loose_version_ordering_for_maven_family():
    assert V.cmp("Maven", "2.15.0", "2.14.1") > 0 and V.cmp("Maven", "1.0-rc1", "1.0") < 0 and V.is_prerelease("Maven", "1.0-SNAPSHOT")
    assert V.cmp("RubyGems", "7.0.0", "6.1.7.4") > 0 and V.cmp("NuGet", "13.0.1", "12.0.3") > 0


def test_tier3_detection_only(tmp_path):
    (tmp_path / "pubspec.yaml").write_text("name: x"); (tmp_path / ".github/workflows").mkdir(parents=True); (tmp_path / "Package.swift").write_text("")
    assert {d["ecosystem"] for d in E.detect_only(tmp_path)} == {"Pub", "GitHub Actions", "SwiftURL"}
    assert E.detect(tmp_path) is None


def test_minitest_verbose_parser():
    r = BundlerEcosystem.parse_minitest("Run options: -v\n\nCodecTest#test_a = 0.00 s = .\nCodecTest#test_b = 0.01 s = F\nCodecTest#test_c = 0.00 s = S\n")
    assert (r.passed, r.failed, r.skipped) == (["CodecTest#test_a"], ["CodecTest#test_b"], ["CodecTest#test_c"])
