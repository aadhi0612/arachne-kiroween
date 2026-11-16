# ruff: noqa: F811  (pytest fixtures imported from sibling test modules)
"""New-project scaffolding: every generator against golden files, strict input validation, version resolution
(offline, with a fake registry and an in-memory advisory store), round-trips through the repo's own manifest parsers,
the KB-pack coverage guarantee, and the /v1/scaffold routes (auth, CSRF, scope, rate limit, zip). No network."""
import datetime as dt
import io
import json
import os
import re
import zipfile
from pathlib import Path

import pytest
import yaml

from remediation import scaffold as S
from remediation.ecosystems import REGISTRY
from remediation.kbpaths import LANG_OF_OSV
from remediation.registry import VersionInfo
from remediation.vulndb.models import Advisory, Affected
from remediation.vulndb.store import VulnStore
from conftest import KB
from test_metering_flow import w, person, bearer  # noqa: F401  (fixture + helpers)
from test_scm_connections import _org_member

GOLDEN = Path(__file__).parent / "golden_scaffold"
NOW = dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)
OLD = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)

# (resolved package, package given a version, package the registry does not know) per language
NAMES = {
    "python": ("requests", "flask", "no-such-pkg"),
    "javascript": ("express", "@types/node", "no-such-pkg"),
    "java": ("org.slf4j:slf4j-api", "junit:junit", "no.such:pkg"),
    "go": ("github.com/gin-gonic/gin", "golang.org/x/text", "example.com/no/such"),
    "rust": ("serde", "tokio", "no-such-crate"),
    "php": ("monolog/monolog", "symfony/console", "no/such"),
    "ruby": ("rails", "rack", "no-such-gem"),
    "dotnet": ("Newtonsoft.Json", "Serilog", "No.Such.Pkg"),
    "dart": ("http", "path", "no_such_pkg"),
    "swift": ("apple/swift-argument-parser", "vapor/vapor", "no/such"),
    "erlang": ("cowboy", "jsx", "no_such_pkg"),
}
GIVEN = {"go": "v1.0.0"}


def _infos(eco: str) -> list[VersionInfo]:
    pre = "v" if eco == "Go" else ""
    vs = ["1.0.0", "1.2.0", "2.0.0-rc1", "2.1.0"]
    return [VersionInfo(pre + v, OLD) for v in vs]


class FakeRegistry:
    """Same 4 releases for every name except 'no-such...', which is unknown; Swift has no registry."""
    def __init__(self): self.calls = []

    def versions(self, eco, name):
        self.calls.append((eco, name))
        if eco == "SwiftURL": raise KeyError(eco)
        return [] if "such" in name.lower() else _infos(eco)


def vulns_for(language: str) -> VulnStore:
    """2.1.0 of the first package of each language is affected (so the newest release must be skipped)."""
    eco = S.LANGUAGES[language].eco
    st = VulnStore()
    st.add(Advisory("FIX-SCAF-1", [], "affects 2.1.0", [Affected(eco, NAMES[language][0].lower(),
           [{"type": "ECOSYSTEM", "events": [{"introduced": "2.1.0"}, {"fixed": "2.1.1"}]}])], "HIGH", "test", "fixture"))
    st.add(Advisory("FIX-SCAF-2", [], "affects 1.0.0", [Affected(eco, NAMES[language][1].lower(),
           [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}])], "HIGH", "test", "fixture"))
    return st


def golden_plan(language):
    r, g, m = NAMES[language]
    return S.plan(language, [{"name": r}, {"name": g, "version": GIVEN.get(language, "1.0.0")}, {"name": m}], "Demo App",
                  registry=FakeRegistry(), vulns=vulns_for(language), now=NOW)


# ---------------------------------------------------------------- golden files, one per language
@pytest.mark.parametrize("language", sorted(NAMES))
def test_golden_output(language):
    p = golden_plan(language)
    d = GOLDEN / language
    if os.environ.get("UPDATE_GOLDEN"):
        for f in list(d.rglob("*")) if d.exists() else []:
            if f.is_file(): f.unlink()
        for path, text in p.files.items():
            (d / path).parent.mkdir(parents=True, exist_ok=True); (d / path).write_text(text)
    want = {str(f.relative_to(d)): f.read_text() for f in d.rglob("*") if f.is_file()}
    assert p.files == want
    # the resolved package skipped the vulnerable newest release and the pre-release, to the newest safe one
    pinned = {k.name: k.version for k in p.pins}
    v = "v1.2.0" if language == "go" else "1.2.0"
    if language != "swift":
        assert pinned[NAMES[language][0]] == v
        assert pinned[NAMES[language][2]] is None
    else:
        assert all(x is None for k, x in pinned.items() if k != NAMES[language][1])
    assert "README.md" in p.files and ".gitignore" in p.files


@pytest.mark.parametrize("language", sorted(NAMES))
def test_output_is_deterministic_and_order_independent(language):
    a, b = golden_plan(language), golden_plan(language)
    assert a.files == b.files
    r, g, m = NAMES[language]
    v = GIVEN.get(language, "1.0.0")
    flipped = S.plan(language, [{"name": m}, {"name": g, "version": v}, {"name": r}], "Demo App",
                     registry=FakeRegistry(), vulns=vulns_for(language), now=NOW)
    assert flipped.files == a.files
    z1, z2 = S.to_zip(a), S.to_zip(b)
    assert z1 == z2


def test_offline_without_version_data_leaves_unpinned_and_says_so():
    for language, (r, _g, _m) in NAMES.items():
        f = S.scaffold(language, [{"name": r}], "x")
        readme = f["README.md"]
        assert "unpinned" in readme and "no version data source is configured" in readme, language
        assert all(p.version is None for p in S.plan(language, [{"name": r}], "x").pins), language


def test_registry_failure_is_unpinned_not_invented():
    class Down:
        def versions(self, e, n): raise OSError("offline")
    p = S.plan("python", [{"name": "requests"}], "x", registry=Down(), vulns=VulnStore(), now=NOW)
    assert p.pins[0].version is None and "no version data is available" in p.pins[0].why
    assert "requests==" not in p.files["requirements.txt"]


def test_advisory_lookup_failure_is_never_read_as_safe():
    class Boom:
        def lookup(self, *a): raise RuntimeError("db down")
    p = S.plan("python", [{"name": "requests"}], "x", registry=FakeRegistry(), vulns=Boom(), now=NOW)
    assert p.pins[0].version is None


def test_cooldown_skips_fresh_release_and_no_safe_version_is_unpinned():
    class Fresh:
        def versions(self, e, n): return [VersionInfo("1.0.0", OLD), VersionInfo("1.1.0", NOW - dt.timedelta(days=2))]
    p = S.plan("python", [{"name": "requests"}], "x", registry=Fresh(), vulns=VulnStore(), now=NOW)
    assert p.pins[0].version == "1.0.0" and "less than 7 days" in p.pins[0].why
    class AllBad:
        def versions(self, e, n): return [VersionInfo("1.0.0", OLD)]
    st = VulnStore()
    st.add(Advisory("X-1", [], "s", [Affected("PyPI", "requests", [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}])], license="fixture"))
    p = S.plan("python", [{"name": "requests"}], "x", registry=AllBad(), vulns=st, now=NOW)
    assert p.pins[0].version is None and "none is claimed safe" in p.pins[0].why


def test_explicit_version_with_known_advisory_is_kept_and_flagged():
    p = S.plan("python", [{"name": "flask", "version": "0.5"}], "x", registry=FakeRegistry(), vulns=vulns_for("python"), now=NOW)
    assert "flask==0.5" in p.files["requirements.txt"]
    assert "FIX-SCAF-2" in p.files["README.md"] and any("advisory" in n for n in p.notes)


def test_explicit_version_is_never_overridden_by_resolution():
    p = S.plan("python", [{"name": "requests", "version": "9.9.9"}], "x", registry=FakeRegistry(), vulns=vulns_for("python"), now=NOW)
    assert "requests==9.9.9" in p.files["requirements.txt"]


# ---------------------------------------------------------------- real KB data
def test_resolves_against_the_real_kb_store():
    """acme-yamlish 1.0.0 is affected in the KB (fixed in 1.0.1): with 1.0.0 .. 2.0.0 offered, the newest safe wins."""
    store = VulnStore.load(KB)
    class R:
        def versions(self, e, n): return [VersionInfo(v, OLD) for v in ("1.0.0", "1.0.1", "1.1.0")]
    p = S.plan("python", [{"name": "acme-yamlish"}], "x", registry=R(), vulns=store, now=NOW)
    assert p.pins[0].version in ("1.0.1", "1.1.0")
    assert store.lookup("PyPI", "acme-yamlish", "1.0.0")            # the scenario is real


# ---------------------------------------------------------------- round trips through the repo's own parsers
def _write(tmp_path, files):
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True); (tmp_path / path).write_text(text)
    return tmp_path


def _deps(language, tmp_path, pkgs):
    return {(d.name.lower()): d.version.lstrip("v") for d in REGISTRY[{"python": "pip", "javascript": "npm", "java": "maven", "go": "go",
            "rust": "cargo", "dotnet": "nuget"}[language]].declared_deps(tmp_path)}


@pytest.mark.parametrize("language,pkgs", [
    ("python", [("requests", "2.31.0"), ("Flask", "3.0.0")]),
    ("javascript", [("express", "4.18.2"), ("@types/node", "20.1.0")]),
    ("java", [("org.slf4j:slf4j-api", "2.0.9"), ("junit:junit", "4.13.2")]),
    ("go", [("github.com/gin-gonic/gin", "v1.9.1"), ("golang.org/x/text", "v0.14.0")]),
    ("rust", [("serde", "1.0.190"), ("tokio", "1.34.0")]),
    ("dotnet", [("Newtonsoft.Json", "13.0.3"), ("Serilog", "3.1.1")]),
])
def test_roundtrip_with_existing_ecosystem_parsers(language, pkgs, tmp_path):
    files = S.scaffold(language, [{"name": n, "version": v} for n, v in pkgs], "rt")
    got = _deps(language, _write(tmp_path, files), pkgs)
    from remediation.vulndb.models import norm_name
    eco = S.LANGUAGES[language].eco
    assert got == {n.lower() if eco != "PyPI" else norm_name("PyPI", n): v.lstrip("v") for n, v in pkgs}


def test_roundtrip_composer_gemfile_pubspec_rebar_package_swift(tmp_path):
    f = S.scaffold("php", [{"name": "monolog/monolog", "version": "3.5.0"}], "rt")
    assert json.loads(f["composer.json"])["require"]["monolog/monolog"] == "3.5.0"
    (tmp_path / "php").mkdir()
    assert REGISTRY["composer"].detect(_write(tmp_path / "php", f))
    f = S.scaffold("ruby", [{"name": "rails", "version": "7.1.2"}, {"name": "rack"}], "rt")
    assert re.findall(r"^gem '([^']+)'(?:, '= ([^']+)')?$", f["Gemfile"], re.M) == [("rack", ""), ("rails", "7.1.2")]
    f = S.scaffold("dart", [{"name": "http", "version": "1.2.0"}], "my-dart")
    y = yaml.safe_load(f["pubspec.yaml"])
    assert y["dependencies"] == {"http": "1.2.0"} and y["name"] == "my_dart" and y["environment"]["sdk"]
    f = S.scaffold("dart", [{"name": "http"}], "x", registry=None)
    assert yaml.safe_load(f["pubspec.yaml"])["dependencies"] == {"http": "any"}
    f = S.scaffold("swift", [{"name": "apple/swift-argument-parser", "version": "1.3.0"}], "my-tool")
    assert '.package(url: "https://github.com/apple/swift-argument-parser.git", exact: "1.3.0")' in f["Package.swift"]
    assert set(f) == {"Package.swift", "README.md", ".gitignore"}
    f = S.scaffold("erlang", [{"name": "cowboy", "version": "2.10.0"}], "x")
    assert re.search(r'\{deps, \[\n    \{cowboy, "2\.10\.0"\}\n\]\}\.', f["rebar.config"])
    from remediation.ecosystems import detect_only
    for lang, m, eco in (("dart", "pubspec.yaml", "Pub"), ("swift", "Package.swift", "SwiftURL"), ("erlang", "rebar.config", "Hex")):
        d = tmp_path / lang; d.mkdir(); _write(d, S.scaffold(lang, [], "x"))
        assert [x["ecosystem"] for x in detect_only(d)] == [eco] and (d / m).exists()


def test_maven_pom_is_well_formed_xml_and_other_json_manifests_parse():
    from defusedxml import ElementTree as ET
    ET.fromstring(S.scaffold("java", [{"name": "a.b:c", "version": "1.0"}, {"name": "x:y"}], "x")["pom.xml"])
    ET.fromstring(S.scaffold("dotnet", [{"name": "A.B", "version": "1.0.0"}], "x")["x.csproj"])
    json.loads(S.scaffold("javascript", [], "x")["package.json"])
    import tomllib
    t = tomllib.loads(S.scaffold("rust", [{"name": "serde", "version": "1.0.1"}], "my-crate")["Cargo.toml"])
    assert t["package"]["name"] == "my-crate" and t["dependencies"] == {"serde": "=1.0.1"}


# ---------------------------------------------------------------- validation
BAD_NAMES = {
    "python": ["-r evil.txt", "--index-url=http://x", "a; rm -rf /", "git+https://x/y", "../x", "a b", "a==1", "a\nb", "", "  ", "$(id)", "a`b`"],
    "javascript": ["../x", "@scope/../x", "UPPER", "https://x/y.tgz", "-g", "a/b", "@/x", "file:../x", "a b", "git+ssh://x"],
    "java": ["a:b:c", "a;b:c", "../x:y", "-a:b", "noartifact", ":b", "a:", "a:b$"],
    "go": ["../x", "github.com/../x", "-x/y.z", "nodot/x", "http://github.com/x/y", "github.com//x", "github.com/x y", "x.y"],
    "rust": ["-x", "1abc", "a/b", "a b", "../x", "a;b"],
    "php": ["Vendor/Pkg", "a", "a/b/c", "../x", "-a/b", "a/b;c", "a/ b"],
    "ruby": ["-x", "a b", "a;b", "../x", "a/b", "'; drop"],
    "dotnet": ["-x", "a b", "a;b", "../x", "a/b", "\"><x"],
    "dart": ["Http", "-x", "a-b", "../x", "1a", "a b"],
    "swift": ["https://evil.com/x", "a", "a/b/c", "../x", "-a/b", "a/b;c", "a/..", "git@github.com:a/b"],
    "erlang": ["Cowboy", "-x", "a-b", "../x", "{x", "a b"],
}


@pytest.mark.parametrize("language", sorted(NAMES))
def test_bad_package_names_are_rejected(language):
    for bad in BAD_NAMES[language]:
        with pytest.raises(S.ScaffoldError) as e:
            S.scaffold(language, [{"name": bad}], "x")
        assert e.value.status == 422 and e.value.code == "invalid_package", (language, bad)
    ok = NAMES[language][0]
    assert S.scaffold(language, [{"name": ok}], "x")


@pytest.mark.parametrize("bad", ["latest", "^1.0.0", "~1.0", "1.0.0 || 2.0.0", ">=1", "1.0.0\nrm -rf", "-1.0.0", "file:../x", "1.0.0; id",
                                 "git+https://x/y", "", "x" * 80, "1.0.0\"", "1.0.0<", "*"])
def test_bad_versions_are_rejected(bad):
    if bad == "":
        assert S.scaffold("python", [{"name": "requests", "version": ""}], "x")           # empty = not given
        return
    with pytest.raises(S.ScaffoldError) as e:
        S.scaffold("python", [{"name": "requests", "version": bad}], "x")
    assert e.value.code == "invalid_version"


def test_other_bad_inputs():
    for pk in ("requests", {"name": 5}, 5, None, {"nope": 1}, [], {"name": "a", "version": 5}):
        if pk == "requests":
            assert S.scaffold("python", ["requests"], "x")           # a bare string means a name
            continue
        with pytest.raises(S.ScaffoldError): S.scaffold("python", [pk], "x")
    with pytest.raises(S.ScaffoldError) as e: S.scaffold("python", {"name": "a"}, "x")
    assert e.value.code == "invalid_packages"
    with pytest.raises(S.ScaffoldError) as e: S.scaffold("python", [{"name": "a"}, {"name": "A"}], "x")
    assert e.value.code == "duplicate_package"
    with pytest.raises(S.ScaffoldError) as e: S.scaffold("python", [{"name": "a_b"}, {"name": "a-b"}], "x")
    assert e.value.code == "duplicate_package"                        # PyPI treats them as one package
    with pytest.raises(S.ScaffoldError): S.scaffold("python", [{"name": "a" * 101}], "x")
    with pytest.raises(S.ScaffoldError): S.scaffold("python", [], "x" * 101)
    with pytest.raises(S.ScaffoldError): S.scaffold("python", [], 5)


def test_package_count_limit():
    ok = [{"name": f"p{i}"} for i in range(S.MAX_PACKAGES)]
    assert len(S.scaffold("python", ok, "x")["requirements.txt"].splitlines()) == S.MAX_PACKAGES + 1
    with pytest.raises(S.ScaffoldError) as e: S.scaffold("python", ok + [{"name": "extra"}], "x")
    assert e.value.code == "too_many_packages"


@pytest.mark.parametrize("raw,slug", [("My App!", "my-app"), ("../../etc/passwd", "etc-passwd"), ("", "my-project"), (None, "my-project"),
                                      ("123", "p-123"), ("  --x--  ", "x"), ("Ünï cödé", "n-c-d"), ("a" * 100, "a" * 40),
                                      ("x; rm -rf /", "x-rm-rf"), ("<script>", "script"), ("C:\\win", "c-win"), ("$(id)", "id")])
def test_project_name_is_slugified(raw, slug):
    assert S.slugify(raw) == slug
    f = S.scaffold("python", [], raw)
    assert all(re.fullmatch(r"[A-Za-z0-9._/-]+", p) for p in f) and f["README.md"].startswith(f"# {slug}\n")


@pytest.mark.parametrize("language", sorted(NAMES))
def test_slug_never_reaches_a_path_unsafely(language):
    for raw in ("../../x", "/etc/passwd", "a\\b", "x\x00y", "..", "."):
        for path in S.scaffold(language, [], raw):
            assert not path.startswith("/") and ".." not in path.split("/") and "\\" not in path and "\x00" not in path


def test_unsupported_language_lists_supported_never_guesses():
    for lang in ("cobol", "", None, 5, "Python", "../python", "typescript", "github-actions", "elixir"):
        with pytest.raises(S.ScaffoldError) as e:
            S.scaffold(lang, [{"name": "x"}], "x")
        err = e.value
        assert err.status == 422 and err.code == "language_not_supported" and err.field == "language"
        assert "not supported yet" in err.detail and all(k in err.detail for k in S.LANGUAGES)
        assert err.extra["supported"] == list(S.LANGUAGES)


# ---------------------------------------------------------------- coverage guarantee
def test_every_kb_language_pack_has_a_generator_and_every_generator_a_pack():
    kb = {p.name for p in (KB / "languages").iterdir() if p.is_dir()}
    assert kb == set(S.LANGUAGES) | set(S.NOT_SCAFFOLDABLE), "a KB language has no generator (or a generator has no KB pack)"
    assert not set(S.LANGUAGES) & set(S.NOT_SCAFFOLDABLE)
    for key, lang in S.LANGUAGES.items():
        assert key == lang.key and lang.eco in S._RES and lang.eco in S.NAME_HELP and key in S.GI
        assert callable(lang.build) and lang.gitignore and lang.install
        assert lang.manifest in S.scaffold(key, [], "x") or lang.manifest.replace("{name}", "x") in S.scaffold(key, [], "x")
    # the repo's own ecosystem -> language table agrees
    for osv, key in LANG_OF_OSV.items():
        assert S.LANGUAGES[key].eco == osv


def test_supported_listing_names_each_manifest():
    got = {x["language"]: x["manifest"] for x in S.supported()}
    assert got["python"] == "requirements.txt" and got["dotnet"] == "<project-name>.csproj" and got["javascript"] == "package.json"
    assert got == {k: v.manifest.replace("{name}", "<project-name>") for k, v in S.LANGUAGES.items()}


def test_zip_is_flat_under_the_project_folder():
    p = golden_plan("python")
    z = zipfile.ZipFile(io.BytesIO(S.to_zip(p)))
    assert sorted(z.namelist()) == [f"demo-app/{n}" for n in sorted(p.files)]
    assert z.read("demo-app/requirements.txt").decode() == p.files["requirements.txt"]


# ---------------------------------------------------------------- API
@pytest.fixture()
def ws(w):
    w.svc.registry, w.svc.vulns = FakeRegistry(), vulns_for("python")
    return w


BODY = {"language": "python", "project_name": "My Demo", "packages": [{"name": "requests"}, {"name": "flask", "version": "1.0.0"}]}


def test_api_languages_and_generate(ws):
    a = person(ws)
    r = a.c.get("/v1/scaffold/languages")
    assert r.status_code == 200 and {x["language"] for x in r.json()["languages"]} == set(S.LANGUAGES)
    r = a.c.post("/v1/scaffold", json=BODY)
    assert r.status_code == 200, r.text
    j = r.json()
    files = {f["path"]: f["content"] for f in j["files"]}
    assert files["requirements.txt"].splitlines()[1:] == ["flask==1.0.0", "requests==1.2.0"]
    assert j["language"] == "python" and j["project_name"] == "my-demo" and j["notes"] and "README.md" in files
    assert {p["name"]: p["version"] for p in j["packages"]} == {"flask": "1.0.0", "requests": "1.2.0"}


def test_api_zip_download(ws):
    a = person(ws)
    r = a.c.post("/v1/scaffold/zip", json=BODY)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert r.headers["content-disposition"] == 'attachment; filename="my-demo.zip"'
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert sorted(z.namelist()) == ["my-demo/.gitignore", "my-demo/README.md", "my-demo/requirements.txt"]
    assert "requests==1.2.0" in z.read("my-demo/requirements.txt").decode()
    j = a.c.post("/v1/scaffold", json=BODY).json()
    assert z.read("my-demo/README.md").decode() == next(f["content"] for f in j["files"] if f["path"] == "README.md")


def test_api_unsupported_language_is_422_with_the_list(ws):
    a = person(ws)
    for path in ("/v1/scaffold", "/v1/scaffold/zip"):
        r = a.c.post(path, json={**BODY, "language": "cobol"})
        assert r.status_code == 422
        b = r.json()
        assert b["error"] == "language_not_supported" and b["field"] == "language" and set(b["supported"]) == set(S.LANGUAGES)
        assert "not supported yet" in b["detail"]


def test_api_validation_errors_are_plain_and_do_not_echo_the_body(ws):
    a = person(ws)
    r = a.c.post("/v1/scaffold", json={**BODY, "packages": [{"name": "--evil"}]})
    assert r.status_code == 422 and r.json()["error"] == "invalid_package" and r.json()["field"] == "packages"
    assert a.c.post("/v1/scaffold", content=b"{nope", headers={"content-type": "application/json"}).json()["error"] == "invalid_json"
    assert a.c.post("/v1/scaffold", json=[1]).status_code == 422
    big = {**BODY, "packages": [{"name": f"p{i}"} for i in range(S.MAX_PACKAGES + 1)]}
    assert a.c.post("/v1/scaffold", json=big).json()["error"] == "too_many_packages"
    assert a.c.post("/v1/scaffold", content=b"x" * 70000).status_code == 413


def test_api_requires_a_signed_in_person_and_csrf(ws):
    from fastapi.testclient import TestClient
    anon = TestClient(ws.app, base_url=ws.bearer.base_url, raise_server_exceptions=False)
    assert anon.get("/v1/scaffold/languages").status_code == 401
    assert anon.post("/v1/scaffold", json=BODY).status_code == 401
    assert anon.post("/v1/scaffold/zip", json=BODY).status_code == 401
    a = person(ws)
    no_csrf = {k: v for k, v in a.c.headers.items() if k.lower() != "x-csrf-token"}
    for path in ("/v1/scaffold", "/v1/scaffold/zip"):
        assert a.c.post(path, json=BODY, headers={**no_csrf, "x-csrf-token": "bad"}).status_code == 403
    nocsrf = TestClient(ws.app, base_url=ws.bearer.base_url, raise_server_exceptions=False, cookies=dict(a.c.cookies))
    assert nocsrf.get("/v1/scaffold/languages").status_code == 200                    # a read needs no CSRF token
    for path in ("/v1/scaffold", "/v1/scaffold/zip"):
        assert nocsrf.post(path, json=BODY).status_code == 403                        # a cookie session POST without the token


def test_api_read_only_scope_is_enough_and_other_scopes_are_not(ws):
    owner = person(ws)
    _org, viewer, _h = _org_member(ws, owner, "viewer")
    assert viewer.post("/v1/scaffold", json=BODY).status_code == 200
    ro = bearer(ws, owner.tenant, ["projects:read"], account_id=owner.aid)
    assert ws.bearer.post("/v1/scaffold", json=BODY, headers=ro).status_code == 200      # a bearer token needs no CSRF
    no = bearer(ws, owner.tenant, ["jobs:read"], account_id=owner.aid)
    assert ws.bearer.post("/v1/scaffold", json=BODY, headers=no).status_code == 403
    assert ws.bearer.get("/v1/scaffold/languages", headers=no).status_code == 403
    svc_cred = bearer(ws, owner.tenant, ["projects:read"])                                # a service credential: no person
    r = ws.bearer.post("/v1/scaffold", json=BODY, headers=svc_cred)
    assert r.status_code == 403 and r.json()["error"] == "account_required"


def test_api_stores_nothing_and_pushes_nothing(ws):
    a = person(ws)
    before = a.c.get("/api/projects").json()
    assert a.c.post("/v1/scaffold", json=BODY).status_code == 200
    assert a.c.get("/api/projects").json() == before and a.c.get("/v1/scm/connections").json() == []


def test_api_is_rate_limited_per_person(ws):
    # the production router's own limiter: 20 requests a minute per person
    a = person(ws)
    codes = [a.c.get("/v1/scaffold/languages").status_code for _ in range(25)]
    assert codes[:20] == [200] * 20 and 429 in codes[20:]
    b = person(ws)
    assert b.c.get("/v1/scaffold/languages").status_code == 200                 # another person is unaffected


def test_connect_view_has_the_new_project_card_and_stays_self_contained(ws):
    from fastapi.testclient import TestClient
    a = person(ws)
    html = a.c.get("/app").text
    assert "Start a new project" in html and "/v1/scaffold/languages" in html and "/v1/scaffold/zip" in html
    assert "alert(" not in html and "innerHTML" not in html
    css = TestClient(ws.app, base_url=ws.bearer.base_url).get("/static/app.css").text
    assert ".scf-pre" in css and "http://" not in css.replace("http://www.w3.org", "")


def test_swift_advisories_named_by_url_are_found():
    st = VulnStore()
    st.add(Advisory("FIX-SWIFT-1", [], "s", [Affected("SwiftURL", "github.com/apple/swift-argument-parser",
           [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}])], license="fixture"))
    p = S.plan("swift", [{"name": "apple/swift-argument-parser", "version": "1.0.0"}], "x", vulns=st)
    assert "FIX-SWIFT-1" in p.pins[0].why and p.pins[0].checked


def test_failed_check_of_a_given_version_is_said_and_claims_nothing():
    class Boom:
        def lookup(self, *a): raise RuntimeError("db down")
    p = S.plan("python", [{"name": "requests", "version": "2.31.0"}], "x", vulns=Boom())
    assert "Could not check" in p.pins[0].why and not p.pins[0].checked
    assert "Pins were checked" not in p.files["README.md"]


def test_registry_budget_degrades_to_unpinned(monkeypatch):
    import threading
    release = threading.Event()
    class Slow:
        def versions(self, e, n): release.wait(5); return []
    monkeypatch.setattr(S, "FETCH_BUDGET_S", 0.2)
    try:
        p = S.plan("python", [{"name": "requests"}], "x", registry=Slow(), vulns=VulnStore(), now=NOW)
    finally:
        release.set()
    assert p.pins[0].version is None and "did not answer in time" in p.pins[0].why
