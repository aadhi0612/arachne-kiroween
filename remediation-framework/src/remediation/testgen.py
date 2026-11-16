"""Deterministic test generation for the fix pipeline (no LLM).

For every package the fix upgraded, write a small smoke/regression test that proves, with the project's own test
runner, that the upgraded dependency (1) is installed at the planned version, (2) can be loaded, and (3) still exposes
the names this project's own source imports from it (Python and JavaScript only; a bounded static scan).

This is NOT behavioural coverage: it cannot say the project still works, only that the dependency it now resolves is
the one the plan said and is importable. The existing-tests gate stays the real behavioural signal.

Safety: package names and versions come from untrusted manifests and registries. Both are validated against strict
per-ecosystem patterns that contain no quote, backslash, `$`, `#`, `{`, `}` or whitespace, and are embedded only as
JSON-encoded string literals. A value that fails validation yields "no generator" for that package, never a test.

Ecosystems with no standard in-tree runner we can drive safely (maven, composer, nuget) return an explicit reason.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,63}$")
NAME_RES = {
    "python": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"),
    "js": re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]{0,99}/)?[a-z0-9][a-z0-9._~-]{0,99}$"),
    "go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~/-]{0,199}$"),
    "cargo": re.compile(r"^[A-Za-z0-9_-]{1,64}$"),
    "ruby": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"),
}
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,79}$")
GO_PATH_RE = NAME_RES["go"]
MAX_SYMBOLS, MAX_SCAN_FILES, MAX_SCAN_BYTES, MAX_TESTS = 25, 300, 256_000, 8
SCAN_SKIP = {".git", ".rvenv", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "target", "vendor", ".cargo-home",
             ".gomodcache", ".bundle-clean", "dist", "build", ".tox", ".mypy_cache"}

NO_GENERATOR = {
    "maven": "no standard in-tree smoke-test runner we can drive safely for Maven (JUnit needs a project-specific plugin setup)",
    "composer": "no safe generic runner for Composer projects (PHPUnit setup is project-specific)",
    "nuget": "no safe generic runner for .NET projects (test project layout is project-specific)",
}
PY_ECOS, JS_ECOS = ("pip", "poetry"), ("npm", "yarn", "meteor")


@dataclass
class GenTest:
    path: str
    content: str
    runner: str
    argv: list = field(default_factory=list)
    env: dict = field(default_factory=dict)
    package: str = ""

    def to_dict(self, state="pending", detail="", skipped=0) -> dict:
        return {"path": self.path, "content": self.content, "runner": self.runner, "package": self.package,
                "passed": state == "passed", "state": state, "skipped": skipped, "detail": detail}


def enabled(flag=None) -> bool:
    """ARACHNE_GENERATE_TESTS, default on. An explicit True/False (Ctx.generate_tests) wins over the environment."""
    if flag is not None:
        return bool(flag)
    return os.environ.get("ARACHNE_GENERATE_TESTS", "1").strip().lower() not in ("0", "false", "no", "off", "")


def valid(kind: str, name: str, version: str) -> bool:
    return bool(isinstance(name, str) and isinstance(version, str) and NAME_RES[kind].fullmatch(name) and ".." not in name
                and VERSION_RE.fullmatch(version))


def lit(s: str) -> str:
    """A string literal valid in Python, JavaScript, Go, Rust and (double-quoted, no `#{`) Ruby. Inputs are pre-validated."""
    return json.dumps(s, ensure_ascii=True)


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:60]


def _walk_files(root: Path, suffixes: tuple, limit=MAX_SCAN_FILES):
    n = 0
    for dp, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SCAN_SKIP and not d.startswith("."))
        for f in sorted(files):
            if f.endswith(suffixes):
                p = Path(dp) / f
                if p.is_symlink() or not p.is_file(): continue
                try:
                    if p.stat().st_size > MAX_SCAN_BYTES: continue
                except OSError: continue
                n += 1
                if n > limit: return
                yield p


# ------------------------------------------------------------------ Python
def _py_site(eco, work: Path):
    try:
        if eco.name == "pip": return eco._site(work)
        return next((work / ".venv/lib").glob("python*/site-packages"), None)
    except (StopIteration, OSError, AttributeError):
        return None


def _py_import_names(site, dist: str) -> list[str]:
    """Top-level import names of an installed distribution (top_level.txt, else RECORD), [] when unknown."""
    import importlib.metadata as md
    want = re.sub(r"[-_.]+", "-", dist).lower()
    if site is None: return []
    for d in md.distributions(path=[str(site)]):
        if re.sub(r"[-_.]+", "-", d.metadata.get("Name") or "").lower() != want: continue
        top = d.read_text("top_level.txt")
        if top: return [l.strip() for l in top.splitlines() if l.strip() and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l.strip())]
        names = set()
        for f in d.files or []:
            parts = f.parts
            if parts and not parts[0].endswith((".dist-info", ".egg-info")) and parts[0] != "..":
                n = parts[0][:-3] if parts[0].endswith(".py") else parts[0]
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n) and n != "__pycache__": names.add(n)
        return sorted(names)
    return []


def scan_python_symbols(root: Path, tops: list[str]) -> list[tuple[str, str]]:
    """(module, name) pairs this project's own source takes from the packages whose top-level import names are `tops`:
    `from m import a`, and `alias.attr` for `import m [as alias]`. Imports inside try/except are ignored (optional deps)."""
    tops = set(tops); found: set = set()
    if not tops: return []
    def top_ok(mod): return mod.split(".")[0] in tops
    for p in _walk_files(root, (".py",)):
        if p.name.startswith("test_arachne_"): continue
        try: tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, ValueError, RecursionError): continue
        alias: dict = {}
        def visit(node, in_try):
            if isinstance(node, ast.Try): in_try = True
            if not in_try:
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if top_ok(a.name): alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level and top_ok(node.module):
                    for a in node.names:
                        if a.name != "*": found.add((node.module, a.name))
            for c in ast.iter_child_nodes(node): visit(c, in_try)
        visit(tree, False)
        if alias:
            for n in ast.walk(tree):
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in alias:
                    found.add((alias[n.value.id], n.attr))
    ok = sorted((m, n) for m, n in found if IDENT_RE.fullmatch(n) and not n.startswith("__")
                and all(IDENT_RE.fullmatch(x) for x in m.split(".")))
    return ok[:MAX_SYMBOLS]


PY_TEMPLATE = '''"""Generated by Arachne: deterministic smoke test for the upgraded dependency {dist_doc}.

Proves the dependency is installed at the version the fix planned, can be imported, and still exposes the names this
project's source uses from it. It is NOT behavioural coverage of your code. Safe to keep, edit or delete.
"""
import importlib
import importlib.metadata as md
import importlib.util
import re

import pytest

DIST = {dist}
PLANNED_VERSION = {version}
{symbols_decl}

def _canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _import_names():
    """Import names for DIST: top_level.txt when installed metadata has it, else a conservative normalisation."""
    try:
        top = md.distribution(DIST).read_text("top_level.txt") or ""
    except md.PackageNotFoundError:
        top = ""
    names = [line.strip() for line in top.splitlines() if line.strip()]
    if names:
        return names, "top_level.txt"
    try:
        mapped = sorted(k for k, v in md.packages_distributions().items() if any(_canon(d) == _canon(DIST) for d in v))
    except AttributeError:
        mapped = []
    if mapped:
        return mapped, "packages_distributions"
    return [re.sub(r"[-.]+", "_", DIST).lower()], "normalised"


def test_installed_version_is_the_planned_one():
    try:
        installed = md.version(DIST)
    except md.PackageNotFoundError:
        pytest.fail(DIST + " is not installed after the upgrade")
    try:
        from packaging.version import Version
        same = Version(installed) == Version(PLANNED_VERSION)
    except Exception:
        same = installed == PLANNED_VERSION
    assert same, DIST + " is " + installed + " but the fix planned " + PLANNED_VERSION


def test_package_imports():
    names, how = _import_names()
    errors = []
    for name in names:
        try:
            importlib.import_module(name)
            return
        except ImportError as exc:
            errors.append(name + ": " + str(exc))
    if how == "normalised":
        pytest.skip("cannot map distribution " + DIST + " to an import name (tried " + ", ".join(names) + ")")
    pytest.fail("cannot import " + DIST + " (" + how + "): " + "; ".join(errors))
{symbols_test}'''

PY_SYMBOLS_TEST = '''

@pytest.mark.parametrize("module,name", SYMBOLS)
def test_symbol_used_by_this_project_is_still_exposed(module, name):
    try:
        mod = importlib.import_module(module)
    except ImportError as exc:
        pytest.fail("cannot import " + module + ": " + str(exc))
    if hasattr(mod, name):
        return
    if importlib.util.find_spec(module + "." + name) is not None:
        return
    pytest.fail(module + " no longer exposes " + name)
'''


def gen_python(eco, work, name, version):
    site = _py_site(eco, work)
    tops = _py_import_names(site, name) or [re.sub(r"[-.]+", "_", name).lower()]
    syms = scan_python_symbols(work, tops)
    decl = "SYMBOLS = [" + ", ".join(f"[{lit(m)}, {lit(n)}]" for m, n in syms) + "]\n" if syms else ""
    content = PY_TEMPLATE.format(dist=lit(name), dist_doc=name, version=lit(version), symbols_decl=decl,
                                 symbols_test=PY_SYMBOLS_TEST if syms else "")
    path = f"tests/test_arachne_{slug(name)}_smoke.py"
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": f"{site}:{work}" if site else str(work)}
    return GenTest(path, content, "pytest", [sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "--rootdir", str(work), path], env, name)


# ------------------------------------------------------------------ JavaScript (node:test)
JS_TEMPLATE = '''// Generated by Arachne: deterministic smoke test for the upgraded dependency {pkg_doc}.
// Proves it is installed at the version the fix planned, loads, and still exposes the names this project imports from it.
// NOT behavioural coverage of your code. Run with: node --test arachne-tests/
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const PKG = {pkg};
const PLANNED_VERSION = {version};
const SYMBOLS = {symbols};

function installedVersion() {{
  let file = null;
  try {{ file = require.resolve(PKG + '/package.json', {{ paths: [process.cwd()] }}); }} catch (e) {{ file = null; }}
  if (!file) file = path.join(process.cwd(), 'node_modules', ...PKG.split('/'), 'package.json');
  return JSON.parse(fs.readFileSync(file, 'utf8')).version;
}}

async function load() {{
  try {{
    return require(PKG);
  }} catch (e) {{
    if (e && (e.code === 'ERR_REQUIRE_ESM' || e.code === 'ERR_PACKAGE_PATH_NOT_EXPORTED')) return await import(PKG);
    throw e;
  }}
}}

test(PKG + ' is installed at the planned version', () => {{
  assert.equal(installedVersion(), PLANNED_VERSION);
}});
{load_test}'''

JS_LOAD_TEST = '''
test(PKG + ' loads', async () => {
  assert.ok(await load() !== undefined);
});

test(PKG + ' still exposes the names this project imports', async () => {
  const mod = await load();
  const missing = SYMBOLS.filter((n) => !(n in Object(mod)) && !(mod && mod.default && n in Object(mod.default)));
  assert.deepEqual(missing, []);
});
'''

_JS_DESTRUCT = re.compile(r"""(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_IMPORT = re.compile(r"""import\s*(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]""")


def scan_js_symbols(root: Path, pkg: str) -> list[str]:
    out: set = set()
    for p in _walk_files(root, (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx")):
        if "arachne" in p.name: continue
        try: text = p.read_text(encoding="utf-8", errors="replace")
        except OSError: continue
        for rx, sep in ((_JS_DESTRUCT, ":"), (_JS_IMPORT, " as ")):
            for body, mod in rx.findall(text):
                if mod != pkg: continue
                for part in body.split(","):
                    n = part.strip().split(sep)[0].strip() if part.strip() else ""
                    if IDENT_RE.fullmatch(n) and n != "default": out.add(n)
    return sorted(out)[:MAX_SYMBOLS]


def gen_js(eco, work, name, version):
    types_only = name.startswith("@types/")
    syms = [] if types_only else scan_js_symbols(work, name)
    content = JS_TEMPLATE.format(pkg=lit(name), pkg_doc=name, version=lit(version), symbols=json.dumps(syms), load_test="" if types_only else JS_LOAD_TEST)
    path = f"arachne-tests/arachne_{slug(name)}.smoke.cjs"
    return GenTest(path, content, "node:test", ["node", "--test", path], {}, name)


# ------------------------------------------------------------------ Go
GO_TEMPLATE = '''// Code generated by Arachne; DO NOT EDIT. Deterministic smoke test for the upgraded module {mod_doc}.
// Proves the module resolves at the version the fix planned and that the packages this project imports from it still build.
// NOT behavioural coverage of your code. Safe to keep, edit or delete.
package arachnesmoke

import (
	"os/exec"
	"strings"
	"testing"

{imports})

func TestArachneSmoke_{ident}(t *testing.T) {{
	const module, planned = {mod}, {version}
	goBin, err := exec.LookPath("go")
	if err != nil {{
		t.Skip("go tool not on PATH; cannot ask the module graph for the resolved version")
	}}
	out, err := exec.Command(goBin, "list", "-m", "-f", "{{{{if .Replace}}}}{{{{.Replace.Version}}}}{{{{else}}}}{{{{.Version}}}}{{{{end}}}}", module).Output()
	if err != nil {{
		t.Fatalf("go list -m %s failed: %v", module, err)
	}}
	got := strings.TrimSpace(string(out))
	if got == "" {{
		t.Skip("module is replaced by a local path; no version to compare")
	}}
	trim := func(v string) string {{ return strings.TrimSuffix(strings.TrimPrefix(v, "v"), "+incompatible") }}
	if trim(got) != trim(planned) {{
		t.Fatalf("%s resolves to %s but the fix planned %s", module, got, planned)
	}}
}}
'''


def scan_go_imports(root: Path, module: str) -> list[str]:
    found: set = set()
    rx = re.compile(r'"([^"\s]+)"')
    for p in _walk_files(root, (".go",)):
        if p.name.endswith("_test.go") and "arachne" in p.name: continue
        try: text = p.read_text(encoding="utf-8", errors="replace")
        except OSError: continue
        for m in re.finditer(r'^\s*import\s*(?:\(([^)]*)\)|(?:[\w.]+\s+)?("[^"\n]+"))', text, re.M):
            block = m.group(1) if m.group(1) is not None else m.group(2)
            for path in rx.findall(block):
                if (path == module or path.startswith(module + "/")) and GO_PATH_RE.fullmatch(path): found.add(path)
    return sorted(found)[:3]


def gen_go(eco, work, name, version):
    imps = scan_go_imports(work, name)
    if not imps:
        return f"module {name} is not imported by this project's own Go source (no safe import target)"
    ident = slug(name)
    content = GO_TEMPLATE.format(mod_doc=name, mod=lit(name), version=lit(version), ident=ident,
                                 imports="".join(f"\t_ {lit(i)}\n" for i in imps))
    path = f"arachnesmoke/{ident}/arachne_{ident}_smoke_test.go"
    return GenTest(path, content, "go test", ["go", "test", "-count=1", "-v", "-run", f"^TestArachneSmoke_{ident}$", f"./arachnesmoke/{ident}/"],
                   dict(getattr(eco, "_env", {}) or {}), name)


# ------------------------------------------------------------------ Rust
RUST_TEMPLATE = '''// Generated by Arachne: deterministic smoke test for the upgraded crate {crate_doc}.
// Proves Cargo.lock pins the version the fix planned. It does not import the crate (optional or renamed dependencies would not
// compile). NOT behavioural coverage of your code.
const CRATE: &str = {crate};
const PLANNED_VERSION: &str = {version};

fn locked_versions() -> Vec<String> {{
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).expect("Cargo.lock is readable");
    let (mut name, mut found) = (String::new(), Vec::new());
    for line in lock.lines() {{
        if let Some(v) = line.strip_prefix("name = \\"") {{
            name = v.trim_end_matches('"').to_string();
        }} else if let Some(v) = line.strip_prefix("version = \\"") {{
            if name == CRATE {{
                found.push(v.trim_end_matches('"').to_string());
            }}
        }}
    }}
    found
}}

#[test]
fn arachne_smoke_{ident}_locked_version() {{
    let found = locked_versions();
    assert!(found.iter().any(|v| v == PLANNED_VERSION), "{{}} is locked at {{:?}} but the fix planned {{}}", CRATE, found, PLANNED_VERSION);
}}
'''


def _cargo_info(work: Path):
    try: text = (work / "Cargo.toml").read_text()
    except OSError: return None
    if not re.search(r"^\[package\]", text, re.M): return None
    ed = re.search(r'^edition\s*=\s*"(\d+)"', text, re.M)
    keys = set()
    for sec, body in re.findall(r"^\[((?:dev-)?dependencies(?:\.[^\]]+)?)\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M):
        if "." in sec: keys.add(sec.split(".", 1)[1].strip('"'))
        else: keys |= set(re.findall(r"^\s*([A-Za-z0-9_-]+)\s*=", body, re.M))
    return {"edition": int(ed.group(1)) if ed else 2015, "deps": keys}


def gen_cargo(eco, work, name, version):
    info = _cargo_info(work)
    if info is None: return "Cargo.toml has no [package] (virtual workspace); no place for an integration test"
    ident = slug(name)
    content = RUST_TEMPLATE.format(crate_doc=name, crate=lit(name), version=lit(version), ident=ident)
    path = f"tests/arachne_{ident}_smoke.rs"
    return GenTest(path, content, "cargo test", ["cargo", "test", "--locked", "--test", f"arachne_{ident}_smoke"], {}, name)


# ------------------------------------------------------------------ Ruby (minitest)
RUBY_TEMPLATE = '''# frozen_string_literal: true

# Generated by Arachne: deterministic smoke test for the upgraded gem {gem_doc}.
# Proves it is installed at the version the fix planned and can be required. NOT behavioural coverage of your code.
require 'minitest/autorun'

class ArachneSmoke{klass} < Minitest::Test
  GEM_NAME = {gem}
  PLANNED_VERSION = {version}

  def test_installed_version_is_the_planned_one
    spec = Gem.loaded_specs[GEM_NAME] || Gem::Specification.find_all_by_name(GEM_NAME).first
    refute_nil spec, GEM_NAME + ' is not installed after the upgrade'
    assert_equal PLANNED_VERSION, spec.version.to_s
  end

  def test_gem_can_be_required
    loaded = [GEM_NAME, GEM_NAME.tr('-', '/')].uniq.any? do |lib|
      begin
        require lib
        true
      rescue LoadError
        false
      end
    end
    skip 'cannot map gem ' + GEM_NAME + ' to a require path' unless loaded
  end
end
'''


def gen_ruby(eco, work, name, version):
    if not any(Path(work).glob("test/**/*_test.rb")):
        return "the repository has no test/**/*_test.rb (minitest); adding one would change which runner the project's tests use"
    klass = "".join(p.capitalize() for p in re.split(r"[^a-z0-9]+", name.lower()) if p)
    ident = slug(name)
    content = RUBY_TEMPLATE.format(gem_doc=name, gem=lit(name), version=lit(version), klass=klass)
    path = f"test/arachne_{ident}_smoke_test.rb"
    return GenTest(path, content, "minitest", ["bundle", "exec", "ruby", "-Itest", path], dict(getattr(eco, "_env", {}) or {}), name)


GENERATORS = {**{e: ("python", gen_python) for e in PY_ECOS}, **{e: ("js", gen_js) for e in JS_ECOS},
              "go": ("go", gen_go), "cargo": ("cargo", gen_cargo), "bundler": ("ruby", gen_ruby)}
PROBES = {"pytest": lambda: [sys.executable, "-m", "pytest", "--version"], "node:test": lambda: ["node", "--version"],
          "go test": lambda: ["go", "version"], "cargo test": lambda: ["cargo", "--version"], "minitest": lambda: ["bundle", "--version"]}


MARKER = re.compile(r"[Gg]enerated by Arachne")


def is_ours(path: Path) -> bool:
    """A file this module wrote earlier (header marker in its first lines); only those may be regenerated in place."""
    try: return bool(MARKER.search(path.read_text(encoding="utf-8", errors="replace")[:400]))
    except OSError: return False


def refresh(eco, work: Path, chosen: dict) -> list[str]:
    """Rewrite Arachne tests left by an earlier fix so they pin the NEW version (otherwise the old pin passes at baseline and
    fails after the bump, which test_delta would report as a lost test). Returns the paths rewritten."""
    tests, _ = generate(eco, work, chosen, refresh=True)
    done = []
    for t in tests:
        if (Path(work) / t.path).exists(): write(work, [t]); done.append(t.path)
    return done


def generate(eco, work: Path, chosen: dict, refresh: bool = False) -> tuple[list[GenTest], list[str]]:
    """(tests, notes) for the packages the fix upgraded. `notes` explains every package that got no test.
    With refresh=True a file that already exists AND carries our header is regenerated; any other existing file never is."""
    work = Path(work); tests, notes = [], []
    if eco.name in NO_GENERATOR: return [], [f"no generator for {eco.name}: {NO_GENERATOR[eco.name]}"]
    if eco.name not in GENERATORS: return [], [f"no generator for {eco.name}"]
    kind, fn = GENERATORS[eco.name]
    for name, version in sorted(chosen.items()):
        if not valid(kind, name, version):
            notes.append(f"{name}@{version}: name or version is not in the strict safe character set; no test generated"); continue
        try: r = fn(eco, work, name, version)
        except Exception as e:      # a generator bug must never fail the fix
            notes.append(f"{name}: generator error {type(e).__name__}"); continue
        if isinstance(r, str): notes.append(f"{name}: {r}"); continue
        if (work / r.path).exists() and not (refresh and is_ours(work / r.path)):
            notes.append(f"{name}: {r.path} already exists; not overwritten"); continue
        if any(t.path == r.path for t in tests): notes.append(f"{name}: path collision with another generated test"); continue
        if len(tests) >= MAX_TESTS: notes.append(f"{name}: more than {MAX_TESTS} packages upgraded; no test generated (keeps the PR within the SCM write cap)"); continue
        tests.append(r)
    return tests, notes


def runner_problem(tests: list[GenTest], work: Path, sb) -> str | None:
    """None when the runner for these tests is usable here, else the reason (probed once per runner)."""
    for runner in sorted({t.runner for t in tests}):
        try:
            r = sb.run(PROBES[runner](), Path(work), env=next((t.env for t in tests if t.runner == runner), {}))
        except Exception as e:
            return f"{runner} could not be started ({type(e).__name__})"
        if not r.ok: return f"{runner} is not available in the sandbox"
        if runner == "node:test":
            m = re.match(r"v(\d+)", (r.out or "").strip())
            if not m or int(m.group(1)) < 18: return "node >= 18 is required for node:test"
    return None


def write(work: Path, tests: list[GenTest]) -> None:
    for t in tests:
        p = Path(work) / t.path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t.content, encoding="utf-8")


def _count(rx, text) -> int:
    return sum(int(x) for x in re.findall(rx, text))


def summarise(runner: str, out: str) -> tuple[int, int]:
    """(passed, skipped) counts parsed from a runner's output."""
    if runner == "pytest": return _count(r"(\d+) passed", out), _count(r"(\d+) skipped", out)
    if runner == "node:test": return _count(r"(?:#|ℹ)\s*pass (\d+)", out), _count(r"(?:#|ℹ)\s*skipped (\d+)", out)
    if runner == "go test": return len(re.findall(r"^\s*--- PASS", out, re.M)), len(re.findall(r"^\s*--- SKIP", out, re.M))
    if runner == "cargo test": return _count(r"(\d+) passed", out), _count(r"(\d+) ignored", out)
    return max(0, _count(r"(\d+) runs", out) - _count(r"(\d+) skips", out) - _count(r"(\d+) failures", out) - _count(r"(\d+) errors", out)), _count(r"(\d+) skips", out)


def run(work: Path, sb, tests: list[GenTest]) -> list[dict]:
    """Run each generated test with its runner. state: passed | failed | skipped (every case skipped proves nothing)."""
    res = []
    for t in tests:
        try:
            r = sb.run(t.argv, Path(work), env=t.env)
            text = (r.out or "") + "\n" + (r.err or "")
            passed, skipped = summarise(t.runner, text)
            if not r.ok: state = "failed"
            elif passed == 0 and skipped > 0: state = "skipped"
            elif passed == 0: state = "failed"          # exit 0 but nothing ran: never count it as proof
            else: state = "passed"
            res.append(t.to_dict(state, text.strip()[-600:], skipped))
        except Exception as e:
            res.append(t.to_dict("failed", f"runner crashed: {type(e).__name__}: {e}"))
    return res


def failed(results: list[dict]) -> list[str]:
    return [r["path"] for r in results if r.get("state") == "failed"]
