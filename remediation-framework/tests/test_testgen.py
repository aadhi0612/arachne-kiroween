"""Deterministic test generation: golden output per ecosystem, injection safety, real execution where the toolchain exists,
and the pipeline wiring (gate, evidence, patch, PR content, deleted-test guard). No network."""
import json, os, shutil, subprocess, types, zipfile
from pathlib import Path
import pytest
from remediation import testgen as T, gates as G, evidence
from remediation.pipeline import run, Strategy
from remediation.sandbox import LocalProcessSandbox
from remediation.ecosystems.base import TestReport
from conftest import REPOS

GOLDEN = Path(__file__).parent / "golden" / "testgen"


def eco(name, **kw): return types.SimpleNamespace(name=name, **kw)


def check_golden(fname, text):
    p = GOLDEN / fname
    if os.environ.get("UPDATE_GOLDEN"): p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
    assert p.read_text() == text, f"{fname} differs from golden (UPDATE_GOLDEN=1 to refresh)"


def gen_one(e, work, name, version):
    tests, notes = T.generate(e, work, {name: version})
    assert not notes and len(tests) == 1, notes
    return tests[0]


# ---------------------------------------------------------------- golden output
def py_repo(tmp_path):
    (tmp_path / "app.py").write_text("import yamlish\nfrom yamlish import load, dump\nfrom yamlish.sub import thing\n"
                                     "try:\n    from yamlish import optional\nexcept ImportError:\n    optional = None\nx = yamlish.parse\n")
    return tmp_path


def test_python_golden_with_symbol_scan(tmp_path):
    site = make_site(tmp_path / "s", "acme-yamlish", "1.0.1", "yamlish")
    t = gen_one(eco("pip", _site=lambda r: site), py_repo(tmp_path), "acme-yamlish", "1.0.1")
    assert t.path == "tests/test_arachne_acme_yamlish_smoke.py" and t.runner == "pytest"
    assert 'SYMBOLS = [["yamlish", "dump"], ["yamlish", "load"], ["yamlish", "parse"], ["yamlish.sub", "thing"]]' in t.content
    assert "optional" not in t.content        # imports inside try/except are optional dependencies, never asserted
    check_golden("python.py", t.content)


def test_python_without_symbols_has_no_symbol_test(tmp_path):
    t = gen_one(eco("poetry"), tmp_path, "Requests", "2.32.0")
    assert "SYMBOLS" not in t.content and "test_package_imports" in t.content and t.path == "tests/test_arachne_requests_smoke.py"
    compile(t.content, t.path, "exec")


def test_javascript_golden(tmp_path):
    (tmp_path / "index.js").write_text("const { a, b: c } = require('@acme/lib');\nimport { d as e, f } from '@acme/lib';\nconst { z } = require('other');\n")
    t = gen_one(eco("npm"), tmp_path, "@acme/lib", "2.3.1")
    assert t.path == "arachne-tests/arachne_acme_lib.smoke.cjs" and t.runner == "node:test" and t.argv[:2] == ["node", "--test"]
    assert 'const SYMBOLS = ["a", "b", "d", "f"];' in t.content
    check_golden("javascript.cjs", t.content)


def test_types_packages_only_check_version(tmp_path):
    t = gen_one(eco("yarn"), tmp_path, "@types/node", "22.0.0")
    assert "' loads'" not in t.content


def test_go_golden(tmp_path):
    (tmp_path / "main.go").write_text('package main\n\nimport (\n\t"fmt"\n\tlib "example.com/acme/lib/sub"\n\t"example.com/acme/lib"\n)\n\nfunc main() { fmt.Println(lib.X) }\n')
    t = gen_one(eco("go", _env={"GOFLAGS": "-mod=mod"}), tmp_path, "example.com/acme/lib", "v1.0.1")
    assert t.path == "arachnesmoke/example_com_acme_lib/arachne_example_com_acme_lib_smoke_test.go" and t.env == {"GOFLAGS": "-mod=mod"}
    assert '\t_ "example.com/acme/lib"\n\t_ "example.com/acme/lib/sub"\n' in t.content
    check_golden("go_test.go", t.content)


def test_go_without_import_target_is_no_generator(tmp_path):
    shutil.copytree(REPOS / "go-mod", tmp_path / "r")
    tests, notes = T.generate(eco("go"), tmp_path / "r", {"example.com/acme/lib": "v1.0.1"})
    assert tests == [] and "no safe import target" in notes[0]


def test_rust_golden_lock_check_only(tmp_path):
    shutil.copytree(REPOS / "cargo-app", tmp_path / "r")
    t = gen_one(eco("cargo"), tmp_path / "r", "acme-lib", "1.0.1")
    assert t.path == "tests/arachne_acme_lib_smoke.rs" and "use " not in t.content.replace("// ", "")   # lock check only: never imports the crate
    check_golden("rust.rs", t.content)


def test_rust_virtual_workspace_is_no_generator(tmp_path):
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["a"]\n')
    tests, notes = T.generate(eco("cargo"), tmp_path, {"serde": "1.0.0"})
    assert tests == [] and "virtual workspace" in notes[0]


def test_ruby_only_where_minitest_already_runs(tmp_path):
    tests, notes = T.generate(eco("bundler", _env={}), tmp_path, {"acme-lib": "1.0.1"})
    assert tests == [] and "no test/**/*_test.rb" in notes[0]


def test_ruby_golden(tmp_path):
    (tmp_path / "test").mkdir(); (tmp_path / "test/foo_test.rb").write_text("# existing minitest\n")
    t = gen_one(eco("bundler", _env={}), tmp_path, "acme-lib", "1.0.1")
    assert t.path == "test/arachne_acme_lib_smoke_test.rb" and t.argv[:4] == ["bundle", "exec", "ruby", "-Itest"]
    check_golden("ruby_test.rb", t.content)


@pytest.mark.parametrize("name", ["maven", "composer", "nuget"])
def test_ecosystems_without_generator_say_so(tmp_path, name):
    tests, notes = T.generate(eco(name), tmp_path, {"a": "1.0.0"})
    assert tests == [] and notes[0].startswith(f"no generator for {name}")


def test_existing_file_is_never_overwritten(tmp_path):
    (tmp_path / "tests").mkdir(); (tmp_path / "tests/test_arachne_x_smoke.py").write_text("# mine\n")
    tests, notes = T.generate(eco("pip", _site=lambda r: None), tmp_path, {"x": "1.0.0"})
    assert tests == [] and "already exists" in notes[0]


# ---------------------------------------------------------------- injection safety
HOSTILE = ['x"; import os; os.system("id") #', "x'\nimport os", "a`b", "a${b}", "a#{b}", "a b", "a\\b", "../x", 'x"', "x\n", "", "a" * 300,
           "x;rm -rf /", "x$(id)"]


@pytest.mark.parametrize("econame", ["pip", "poetry", "npm", "yarn", "meteor", "go", "cargo", "bundler"])
def test_hostile_names_and_versions_never_reach_a_generated_file(tmp_path, econame):
    (tmp_path / "test").mkdir(); (tmp_path / "test/foo_test.rb").write_text("")
    for bad in HOSTILE:
        tests, notes = T.generate(eco(econame, _env={}, _site=lambda r: None), tmp_path, {bad: "1.0.0"})
        assert tests == [] and notes and "strict safe character set" in notes[0], bad
        tests, notes = T.generate(eco(econame, _env={}, _site=lambda r: None), tmp_path, {"safe-name": bad})
        assert tests == [] and notes, bad


def test_hostile_symbol_names_from_source_are_filtered(tmp_path):
    (tmp_path / "app.py").write_text("from yamlish import load\nyamlish.__class__\nimport yamlish\nyamlish.ok_name\n")
    assert T.scan_python_symbols(tmp_path, ["yamlish"]) == [("yamlish", "load"), ("yamlish", "ok_name")]
    (tmp_path / "x.js").write_text("const { a, 'b\"; evil()': c, d$ } = require('p');\n")
    assert T.scan_js_symbols(tmp_path, "p") == ["a"]


def test_generated_python_is_valid_and_literals_are_json(tmp_path):
    t = gen_one(eco("pip", _site=lambda r: None), tmp_path, "a.b-c_d", "1.0.0+local.1")
    import ast; ast.parse(t.content)
    assert 'DIST = "a.b-c_d"' in t.content and 'PLANNED_VERSION = "1.0.0+local.1"' in t.content


def test_scan_is_bounded(tmp_path):
    for i in range(T.MAX_SCAN_FILES + 50): (tmp_path / f"m{i}.py").write_text(f"from yamlish import n{i}\n")
    assert len(T.scan_python_symbols(tmp_path, ["yamlish"])) <= T.MAX_SYMBOLS
    (tmp_path / "node_modules").mkdir(); (tmp_path / "node_modules/x.py").write_text("from yamlish import skipme\n")
    assert all(n != "skipme" for _, n in T.scan_python_symbols(tmp_path, ["yamlish"]))


# ---------------------------------------------------------------- switch
def test_env_switch(monkeypatch):
    monkeypatch.delenv("ARACHNE_GENERATE_TESTS", raising=False); assert T.enabled()
    for v in ("0", "false", "OFF", "no"): monkeypatch.setenv("ARACHNE_GENERATE_TESTS", v); assert not T.enabled()
    monkeypatch.setenv("ARACHNE_GENERATE_TESTS", "0"); assert T.enabled(True)
    monkeypatch.setenv("ARACHNE_GENERATE_TESTS", "1"); assert not T.enabled(False)


# ---------------------------------------------------------------- real execution (where the toolchain exists)
def sandbox(tmp_path): return LocalProcessSandbox(tmp_path / "home")


def make_site(tmp_path, dist, version, module, body="def load(): return 1\n"):
    site = tmp_path / "site"; (site / module).mkdir(parents=True, exist_ok=True)
    (site / module / "__init__.py").write_text(body)
    di = site / f"{dist.replace('-', '_')}-{version}.dist-info"; di.mkdir(exist_ok=True)
    (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n"); (di / "top_level.txt").write_text(module + "\n")
    return site


@pytest.mark.parametrize("planned,state", [("1.0.1", "passed"), ("1.0.2", "failed")])
def test_python_test_really_runs_and_detects_wrong_version(tmp_path, planned, state):
    site = make_site(tmp_path, "acme-yamlish", "1.0.1", "yamlish")
    work = tmp_path / "work"; work.mkdir(); (work / "app.py").write_text("from yamlish import load\n")
    t = gen_one(eco("pip", _site=lambda r: site), work, "acme-yamlish", planned)
    assert T.runner_problem([t], work, sandbox(tmp_path)) is None
    T.write(work, [t]); (r,) = T.run(work, sandbox(tmp_path), [t])
    assert r["state"] == state and r["passed"] == (state == "passed"), r["detail"]


def test_python_missing_symbol_fails_and_unmappable_import_skips(tmp_path):
    site = make_site(tmp_path, "acme-yamlish", "1.0.1", "yamlish", body="")
    work = tmp_path / "work"; work.mkdir(); (work / "app.py").write_text("from yamlish import load\n")
    t = gen_one(eco("pip", _site=lambda r: site), work, "acme-yamlish", "1.0.1")
    T.write(work, [t]); (r,) = T.run(work, sandbox(tmp_path), [t])
    assert r["state"] == "failed" and "no longer exposes load" in r["detail"]
    # distribution installed without top_level.txt and with an import name we cannot guess: skip with a reason, not fail
    site2 = tmp_path / "s2"; di = site2 / "weird_dist-1.0.0.dist-info"; di.mkdir(parents=True)
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: weird-dist\nVersion: 1.0.0\n")
    w2 = tmp_path / "w2"; w2.mkdir()
    t2 = gen_one(eco("pip", _site=lambda r: site2), w2, "weird-dist", "1.0.0")
    T.write(w2, [t2]); (r2,) = T.run(w2, sandbox(tmp_path), [t2])
    assert r2["state"] == "passed" and r2["skipped"] == 1 and "cannot map distribution" in r2["detail"]


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("planned,state", [("2.3.1", "passed"), ("2.3.2", "failed")])
def test_node_test_really_runs(tmp_path, planned, state):
    work = tmp_path / "work"; m = work / "node_modules/acme-templ"; m.mkdir(parents=True)
    (m / "package.json").write_text('{"name":"acme-templ","version":"2.3.1","main":"index.js"}'); (m / "index.js").write_text("exports.render = () => 1;\n")
    (work / "app.js").write_text("const { render } = require('acme-templ');\n")
    t = gen_one(eco("npm"), work, "acme-templ", planned)
    assert T.runner_problem([t], work, sandbox(tmp_path)) is None
    T.write(work, [t]); (r,) = T.run(work, sandbox(tmp_path), [t])
    assert r["state"] == state, r["detail"]


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_node_missing_symbol_fails(tmp_path):
    work = tmp_path / "work"; m = work / "node_modules/acme-templ"; m.mkdir(parents=True)
    (m / "package.json").write_text('{"name":"acme-templ","version":"2.3.1","main":"index.js"}'); (m / "index.js").write_text("exports.other = 1;\n")
    (work / "app.js").write_text("const { render } = require('acme-templ');\n")
    t = gen_one(eco("npm"), work, "acme-templ", "2.3.1"); T.write(work, [t])
    assert T.run(work, sandbox(tmp_path), [t])[0]["state"] == "failed"


def go_proxy(tmp_path, version):
    """A file:// GOPROXY holding example.com/acme/lib@version, so the generated Go test can run with no network."""
    base = tmp_path / "proxy/example.com/acme/lib/@v"; base.mkdir(parents=True)
    mod = "module example.com/acme/lib\n\ngo 1.21\n"
    (base / f"{version}.mod").write_text(mod)
    (base / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2024-01-01T00:00:00Z"}))
    with zipfile.ZipFile(base / f"{version}.zip", "w") as z:
        z.writestr(f"example.com/acme/lib@{version}/go.mod", mod)
        z.writestr(f"example.com/acme/lib@{version}/lib.go", "package lib\n\nconst X = 1\n")
    (base / "list").write_text(version + "\n")
    return "file://" + str(tmp_path / "proxy")


@pytest.mark.skipif(not shutil.which("go"), reason="go not installed")
@pytest.mark.parametrize("planned,state", [("v1.0.1", "passed"), ("v1.0.2", "failed")])
def test_go_test_really_runs(tmp_path, planned, state):
    env = {"GOPROXY": go_proxy(tmp_path, "v1.0.1"), "GOFLAGS": "-mod=mod", "GONOSUMDB": "*", "GOSUMDB": "off", "GOTOOLCHAIN": "local",
           "GOMODCACHE": str(tmp_path / "mc"), "GOCACHE": str(tmp_path / "gc")}
    work = tmp_path / "work"; work.mkdir()
    (work / "go.mod").write_text("module demo\n\ngo 1.21\n\nrequire example.com/acme/lib v1.0.1\n")
    (work / "main.go").write_text('package main\n\nimport "example.com/acme/lib"\n\nfunc main() { _ = lib.X }\n')
    sb = sandbox(tmp_path)
    assert sb.run(["go", "mod", "download"], work, env=env).ok
    t = gen_one(eco("go", _env=env), work, "example.com/acme/lib", planned)
    assert T.runner_problem([t], work, sb) is None
    T.write(work, [t]); (r,) = T.run(work, sb, [t])
    assert r["state"] == state, r["detail"]


def test_each_go_test_runs_anchored_in_its_own_package(tmp_path):
    (tmp_path / "main.go").write_text('package main\n\nimport (\n\t_ "example.com/a"\n\t_ "example.com/b"\n)\n')
    tests, notes = T.generate(eco("go", _env={}), tmp_path, {"example.com/a": "v1.0.0", "example.com/b": "v2.0.0"})
    assert len(tests) == 2 and len({t.path.rsplit("/", 1)[0] for t in tests}) == 2
    for t in tests: assert t.argv[-3:-1] == ["-run", f"^TestArachneSmoke_{T.slug(t.package)}$"] and t.argv[-1].startswith("./arachnesmoke/")


def test_no_runner_is_reported_not_raised(tmp_path):
    class Dead:
        def run(self, argv, cwd, env=None, timeout=None): raise FileNotFoundError(argv[0])
    t = gen_one(eco("npm"), tmp_path, "left-pad", "1.3.0")
    assert "could not be started" in T.runner_problem([t], tmp_path, Dead())
    class Old:
        def run(self, argv, cwd, env=None, timeout=None): return types.SimpleNamespace(ok=True, out="v16.0.0\n", err="")
    assert "node >= 18" in T.runner_problem([t], tmp_path, Old())


def test_exit_zero_with_nothing_collected_is_not_proof():
    class Quiet:
        def run(self, argv, cwd, env=None, timeout=None): return types.SimpleNamespace(ok=True, out="no tests ran in 0.01s", err="")
    t = T.GenTest("tests/x.py", "", "pytest", ["pytest"])
    assert T.run(Path("."), Quiet(), [t])[0]["state"] == "failed"


# ---------------------------------------------------------------- gate
def rep(passed=(), failed=(), skipped=()): return TestReport(True, list(passed), list(failed), list(skipped))
def gen(path, state): return {"path": path, "content": "", "runner": "pytest", "state": state, "passed": state == "passed"}


def test_failing_generated_test_fails_gate_and_names_the_file():
    r = G.gate_tests(rep(["a"]), rep(["a"]), [], [gen("tests/test_arachne_x_smoke.py", "failed"), gen("tests/test_arachne_y_smoke.py", "passed")])
    assert r.status == G.FAIL and "tests/test_arachne_x_smoke.py" in r.summary and "test_arachne_y" not in r.summary
    assert r.detail["generated"]["failed"] == ["tests/test_arachne_x_smoke.py"]


def test_failing_generated_test_fails_even_with_no_baseline_tests():
    r = G.gate_tests(rep(), rep(), [], [gen("tests/test_arachne_x_smoke.py", "failed")])
    assert r.status == G.FAIL


def test_passing_generated_tests_do_not_upgrade_an_unverifiable_baseline():
    r = G.gate_tests(rep(), rep(), [], [gen("tests/test_arachne_x_smoke.py", "passed")])
    assert r.status == G.UNVERIFIABLE      # a smoke test is not proof the project's behaviour survived


def test_skipped_generated_test_does_not_fail_but_is_not_counted():
    r = G.gate_tests(rep(["a"]), rep(["a"]), [], [gen("tests/test_arachne_x_smoke.py", "skipped")])
    assert r.status == G.PASS and r.detail["generated"] == {"passed": 0, "failed": [], "skipped": ["tests/test_arachne_x_smoke.py"]}


def test_deleted_or_skipped_existing_tests_still_fail_with_generated_tests_passing():
    ok = [gen("tests/test_arachne_x_smoke.py", "passed")]
    deleted = G.gate_tests(rep(["a", "b"]), rep(["a"]), [], ok)
    assert deleted.status == G.FAIL and deleted.detail["lost"] == ["b"]
    skipped = G.gate_tests(rep(["a", "b"]), rep(["a"], skipped=["b"]), [], ok)
    assert skipped.status == G.FAIL and skipped.detail["newly_skipped"] == ["b"]
    modified = G.gate_tests(rep(["a"]), rep(["a"]), ["tests/test_app.py"], ok)
    assert modified.status == G.FAIL


# ---------------------------------------------------------------- pipeline
def gates(ev): return {g["name"]: g["status"] for g in ev["gates"]}


def test_pipeline_pip_generates_runs_and_ships_tests(ctx):
    ev = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    path = "tests/test_arachne_acme_yamlish_smoke.py"
    assert ev["outcome"] == "verified" and set(gates(ev).values()) == {"pass"}, ev["gates"]
    (g,) = ev["generated_tests"]
    assert g["path"] == path and g["state"] == "passed" and g["passed"] is True and g["runner"] == "pytest" and "acme-yamlish" in g["content"]
    assert path in ev["changed_files"] and f"+++ b/{path}" in ev["diff"] and "--- /dev/null" in ev["diff"]
    assert ev["first_party_files_changed"] == []                       # generated tests are not first-party edits
    td = next(x for x in ev["gates"] if x["name"] == "test_delta")
    assert td["detail"]["generated"]["passed"] == 1 and "generated smoke test" in td["summary"]
    md = evidence.render_markdown(ev, "j1")
    assert "### Generated tests" in md and path in md and "PASSED" in md and "Not behavioural coverage" in md


def test_pipeline_patch_applies_with_git_and_includes_generated_files(ctx, tmp_path):
    ev = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    from remediation.service import Service
    jid = "11111111-2222-3333-4444-555555555555"
    fake = types.SimpleNamespace(job=lambda t, j: {"status": "done", "id": jid, "project_id": "p", "result": ev},
                                 _project=lambda t, p: {"repo": "acme/app"})
    fname, text = Service.job_patch(fake, "t", jid)
    assert "Includes generated smoke tests" in text and "tests/test_arachne_acme_yamlish_smoke.py" in text
    if not shutil.which("git"): pytest.skip("git not installed")
    repo = tmp_path / "r"; shutil.copytree(REPOS / "py-yamlish", repo)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "x.patch").write_text(text)
    subprocess.run(["git", "apply", "--check", "x.patch"], cwd=repo, check=True)
    subprocess.run(["git", "apply", "x.patch"], cwd=repo, check=True)
    assert (repo / "tests/test_arachne_acme_yamlish_smoke.py").read_text() == ev["generated_tests"][0]["content"]


def test_pipeline_npm_generates_node_test(ctx):
    ev = run(REPOS / "npm-templ", ctx, Strategy("resolver_agent", True))
    (g,) = ev["generated_tests"]
    assert ev["outcome"] == "verified" and g["runner"] == "node:test" and g["state"] == "passed" and g["path"] in ev["changed_files"]


def test_pipeline_failing_generated_test_fails_the_gate(ctx, monkeypatch):
    real = T.generate
    def bad(eco_, work, chosen, refresh=False):
        tests, notes = real(eco_, work, chosen, refresh=refresh)
        for t in tests: t.content += "\n\ndef test_forced_failure():\n    assert False, 'generated test is red'\n"
        return tests, notes
    monkeypatch.setattr(T, "generate", bad)
    ev = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    td = next(g for g in ev["gates"] if g["name"] == "test_delta")
    assert td["status"] == "fail" and "tests/test_arachne_acme_yamlish_smoke.py" in td["summary"]
    assert ev["outcome"] == "failed" and "test_delta" in ev["failed_gates"] and ev["generated_tests"][0]["state"] == "failed"


def test_pipeline_no_runner_records_reason_and_does_not_fail(ctx, monkeypatch):
    monkeypatch.setattr(T, "runner_problem", lambda tests, work, sb: "pytest is not available in the sandbox")
    ev = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    assert ev["outcome"] == "verified" and ev["generated_tests"] == []
    assert ev["generated_tests_note"] == "tests not generated: pytest is not available in the sandbox"
    assert "tests/test_arachne_acme_yamlish_smoke.py" not in ev["diff"]
    assert "tests not generated: pytest is not available" in evidence.render_markdown(ev, "j")


def test_pipeline_switch_off(ctx, monkeypatch):
    monkeypatch.setenv("ARACHNE_GENERATE_TESTS", "0")
    ev = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    assert ev["outcome"] == "verified" and ev["generated_tests"] == [] and "disabled" in ev["generated_tests_note"]


def test_pipeline_ecosystem_without_generator_records_reason(ctx):
    ctx.generate_tests = True
    ev = run(REPOS / "java-maven", ctx, Strategy("resolver", True))     # no mvn here: unverifiable, never reaches generation
    assert ev["generated_tests"] == []


def test_pipeline_deleted_test_still_fails_with_generated_tests(ctx):
    ev = run(REPOS / "py-yamlish", ctx, Strategy("plain_bump", True))
    assert gates(ev)["test_delta"] == "fail" and ev["outcome"] == "failed"
    assert next(g for g in ev["gates"] if g["name"] == "test_delta")["detail"]["lost"]


def test_summarise_parses_each_runner():
    assert T.summarise("pytest", "2 passed, 1 skipped in 0.1s") == (2, 1)
    assert T.summarise("pytest", "1 skipped in 0.1s") == (0, 1)
    assert T.summarise("node:test", "# pass 3\n# skipped 1") == (3, 1) and T.summarise("node:test", "ℹ pass 2\nℹ skipped 0") == (2, 0)
    assert T.summarise("go test", "--- PASS: TestA\n--- SKIP: TestB") == (1, 1)
    assert T.summarise("cargo test", "test result: ok. 1 passed; 0 failed; 2 ignored") == (1, 2)
    assert T.summarise("minitest", "3 runs, 3 assertions, 0 failures, 0 errors, 1 skips") == (2, 1)


# ---------------------------------------------------------------- second fix of the same package
def test_refresh_rewrites_only_our_own_earlier_files(tmp_path):
    site = make_site(tmp_path / "s", "acme-yamlish", "1.0.1", "yamlish")
    e = eco("pip", _site=lambda r: site)
    work = tmp_path / "w"; work.mkdir()
    old = gen_one(e, work, "acme-yamlish", "1.0.0"); T.write(work, [old])
    assert T.generate(e, work, {"acme-yamlish": "1.0.1"})[0] == []                    # plain generate never overwrites
    assert T.refresh(e, work, {"acme-yamlish": "1.0.1"}) == [old.path]
    assert 'PLANNED_VERSION = "1.0.1"' in (work / old.path).read_text()
    (work / old.path).write_text("# hand written test that happens to use this name\ndef test_x(): pass\n")
    assert T.refresh(e, work, {"acme-yamlish": "1.0.1"}) == [] and "hand written" in (work / old.path).read_text()


def test_pipeline_second_fix_does_not_lose_the_earlier_generated_test(ctx, tmp_path):
    first = run(REPOS / "py-yamlish", ctx, Strategy("resolver_agent", True))
    assert first["outcome"] == "verified"
    repo = tmp_path / "merged"; shutil.copytree(REPOS / "py-yamlish", repo)
    for f, text in first["changed_files"].items(): (repo / f).parent.mkdir(parents=True, exist_ok=True); (repo / f).write_text(text)
    # the merged PR pinned 1.0.1; simulate the repo being at an older pin that still has a vulnerable newer-fix target
    gpath = "tests/test_arachne_acme_yamlish_smoke.py"
    assert gpath in first["changed_files"]
    (repo / gpath).write_text(first["changed_files"][gpath].replace('PLANNED_VERSION = "1.0.1"', 'PLANNED_VERSION = "1.0.0"'))
    (repo / "requirements.txt").write_text("acme-yamlish==1.0.0\n")        # back at the vulnerable pin, with last time's test present
    again = run(repo, ctx, Strategy("resolver_agent", True))
    td = next(g for g in again["gates"] if g["name"] == "test_delta")
    assert again["outcome"] == "verified" and td["detail"]["lost"] == [], td
    assert 'PLANNED_VERSION = "1.0.1"' in again["changed_files"][gpath]


# ---------------------------------------------------------------- SCM guards accept generated paths (they are new files in the PR)
def test_scm_guards_accept_generated_paths():
    from remediation.scm.guard import ConnectionGuard, GitHubGuard
    paths = ["tests/test_arachne_x_smoke.py", "arachne-tests/arachne_x.smoke.cjs", "arachnesmoke/x/arachne_x_smoke_test.go",
             "tests/arachne_x_smoke.rs", "test/arachne_x_smoke_test.rb"]
    ConnectionGuard.check_files({p: "x" for p in paths})
    g = GitHubGuard("acme/app")
    for p in paths:
        assert g.authorize("PUT", f"/repos/acme/app/contents/{p}", {"message": "m", "content": "c", "branch": "remediation/abcd1234-fix"}) == "write"
