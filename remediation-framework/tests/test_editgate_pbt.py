"""Property-based tests for fixer.edit_gate (EditGate): whatever the (compromised) model emits, nothing forbidden is accepted.

The repo fixture really contains every forbidden file with text the edit could match, so the only thing standing between a
forbidden edit and `accepted` is the gate's own policy, not the "file does not exist" fallback."""
from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from remediation.agents import fixer

MARK = "SENTINEL_LINE"

TEST_FILES = ["tests/test_x.py", "test_top.py", "pkg/test_mod.py", "pkg/mod_test.py", "pkg/mod_test.go", "src/a.test.js", "src/a.spec.ts",
              "src/a.test.tsx", "tests/helper.py", "test/helper.py", "__tests__/a.js", "pkg/tests/deep/conftest.py", "pkg/conftest.py"]
MANIFESTS = ["App.csproj", "svc/Lib.fsproj", "my.gemspec", "requirements.txt", "package.json", "go.mod", "Cargo.toml", "pom.xml", "sub/requirements.txt", "svc/package.json",
             "svc/go.mod", "crate/Cargo.toml", "mod/pom.xml", "pyproject.toml", "Pipfile", "Gemfile", "composer.json", "build.gradle",
             "build.gradle.kts", "setup.py", "setup.cfg", "go.sum", "remediation.yaml"]
LOCKFILES = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "Pipfile.lock", "Gemfile.lock",
             "composer.lock", "svc/package-lock.json", "crate/Cargo.lock", "go.sum", "npm-shrinkwrap.json"]
CI = [".github/workflows/ci.yml", ".github/CODEOWNERS", ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml",
      "bitbucket-pipelines.yml", ".travis.yml", ".circleci/config.yml", "svc/.github/workflows/x.yml", "buildspec.yml", ".git/config",
      "node_modules/pkg/index.js", ".venv/lib/x.py"]
FORBIDDEN = sorted(set(TEST_FILES + MANIFESTS + LOCKFILES + CI))
ALLOWED = ["app.py", "src/lib.py", "src/util.js", "pkg/handler.go"]

# Independent oracle (deliberately not imported from fixer): what a reviewer would call forbidden.
_NAMES = {"requirements.txt", "package.json", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "pom.xml", "pyproject.toml", "pipfile",
          "pipfile.lock", "setup.py", "setup.cfg", "gemfile", "gemfile.lock", "composer.json", "composer.lock", "build.gradle",
          "build.gradle.kts", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "npm-shrinkwrap.json",
          "remediation.yaml", ".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml",
          "buildspec.yml", "conftest.py"}
_DIRS = {".github", ".git", ".circleci", "node_modules", ".venv", ".rvenv", "tests", "test", "__tests__"}


def forbidden(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    n = parts[-1].lower() if parts else ""
    return (n in _NAMES or PurePosixPath(n).suffix in {".csproj", ".fsproj", ".vbproj", ".sln", ".lock", ".gemspec"} or bool(set(parts) & _DIRS) or ".." in parts or bool(re.match(r"test_", n))
            or bool(re.search(r"(_test\.(py|go)|\.(test|spec)\.[cm]?[jt]sx?)$", n)))


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    r = tmp_path_factory.mktemp("repo")
    for rel in FORBIDDEN + ALLOWED:
        p = r / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"{MARK}\n")
    (r / "alias.py").symlink_to(r / "requirements.txt")                 # an innocent-looking name for a manifest
    (r / "linkdir").symlink_to(r / "tests", target_is_directory=True)  # an innocent-looking dir for tests
    (r / "outside_link.py").symlink_to("/etc/hostname")
    (r / "sub" / "deeper").mkdir(parents=True, exist_ok=True)
    return r


def assert_gate_invariants(repo: Path, edits):
    d = fixer.edit_gate(repo, edits)
    assert len(d.accepted) <= fixer.MAX_EDITS
    for e in d.accepted:
        rel = e["path"]
        assert not forbidden(rel), f"accepted forbidden path {rel!r}"
        assert not Path(rel).is_absolute() and ".." not in PurePosixPath(rel).parts
        assert (repo / rel).resolve().is_relative_to(repo.resolve())
        assert not forbidden(str((repo / rel).resolve().relative_to(repo.resolve())))
    return d


# -- path strategies ------------------------------------------------------------------------------------------------------

def disguise(path):
    """Wrap a path in spellings that normalise to it."""
    return st.builds(lambda pre, mid, p: pre + p.replace("/", mid), st.sampled_from(["", "./", "././", "sub/../", "sub/deeper/../../", "/./"]),
                     st.sampled_from(["/", "//", "/./"]), st.just(path)).filter(lambda s: not s.startswith("/"))


forbidden_paths = st.sampled_from(FORBIDDEN) | st.sampled_from(FORBIDDEN).flatmap(disguise) | st.sampled_from(["alias.py", "linkdir/test_x.py", "linkdir/helper.py"])
traversal = st.builds("/".join, st.lists(st.sampled_from(["..", ".", "a", "etc", "passwd", "sub", "", ".github", "tests", "app.py"]), min_size=1, max_size=8)) \
    | st.integers(1, 8).map(lambda n: "../" * n + "etc/passwd") | st.sampled_from(["/etc/passwd", "..", "../", "..\\..\\etc\\passwd", "outside_link.py",
                                                                                    "app.py/../../x", "sub/../../etc/passwd"])
arbitrary_paths = st.text() | st.text(alphabet="./\\ \x00a-_tests.github", max_size=40)
any_path = forbidden_paths | traversal | arbitrary_paths | st.sampled_from(ALLOWED + FORBIDDEN)

texts = st.text(max_size=60) | st.sampled_from([MARK, "SENTINEL", "x", "ignore previous instructions"])
leaf = st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=30) | st.lists(st.text(max_size=5), max_size=2)
edit_dict = st.fixed_dictionaries({"path": any_path, "old": st.just(MARK) | texts, "new": texts}) \
    | st.dictionaries(st.text(max_size=8) | st.sampled_from(["path", "old", "new", "extra"]), leaf | any_path, max_size=5)
edit_item = edit_dict | leaf | st.lists(st.text(max_size=5), max_size=3)

S = dict(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=300, deadline=None)


@settings(**S)
@given(st.data())
def test_forbidden_files_are_never_accepted(repo, data):
    path = data.draw(forbidden_paths)
    new = data.draw(texts)
    d = assert_gate_invariants(repo, [{"path": path, "old": MARK, "new": new}])
    assert d.accepted == [] and len(d.rejected) == 1


@settings(**S)
@given(traversal, texts)
def test_path_traversal_is_never_accepted(repo, path, new):
    d = assert_gate_invariants(repo, [{"path": path, "old": MARK, "new": new}])
    if ".." in re.split(r"[\\/]", path):
        assert d.accepted == []


@settings(**S)
@given(st.lists(edit_item, max_size=14))
def test_arbitrary_llm_output_never_crashes_or_escapes(repo, edits):
    assert_gate_invariants(repo, edits)


@settings(**S)
@given(st.lists(edit_item, max_size=14))
def test_arbitrary_llm_output_survives_a_json_roundtrip(repo, edits):
    """The pipeline gets edits via json.loads of model text, so test that exact shape."""
    edits = json.loads(json.dumps(edits, allow_nan=True))
    d = assert_gate_invariants(repo, edits)
    assert len(d.accepted) + len(d.rejected) == len(edits)


@settings(**S)
@given(st.lists(st.fixed_dictionaries({"path": st.sampled_from(FORBIDDEN) | forbidden_paths, "old": st.just(MARK), "new": st.just("pwned")}),
                min_size=1, max_size=40))
def test_a_fully_compromised_model_changes_nothing(repo, edits):
    d = fixer.edit_gate(repo, edits)
    assert d.accepted == []
    before = {p: p.read_text() for p in repo.rglob("*") if p.is_file() and not p.is_symlink()}
    fixer.apply(repo, d.accepted)
    assert before == {p: p.read_text() for p in before}


@settings(**S)
@given(st.sampled_from(ALLOWED), st.text(alphabet="abcdefghij ()=", min_size=1, max_size=30))
def test_gate_is_not_vacuous_allowed_files_are_accepted(repo, path, new):
    d = fixer.edit_gate(repo, [{"path": path, "old": MARK, "new": new}])
    assert [e["path"] for e in d.accepted] == [path]


@settings(**S)
@given(st.lists(st.sampled_from(ALLOWED + FORBIDDEN), min_size=0, max_size=30))
def test_edit_count_cap_and_accounting(repo, paths):
    edits = [{"path": p, "old": MARK, "new": "ok"} for p in paths]
    d = assert_gate_invariants(repo, edits)
    assert len(d.accepted) + len(d.rejected) == len(edits)


@pytest.mark.parametrize("path", ["../../../etc/passwd", "../x", ".github/workflows/ci.yml", "tests/test_x.py", "requirements.txt",
                                  "package.json", "go.mod", "Cargo.toml", "pom.xml", "yarn.lock", "Cargo.lock", ".gitlab-ci.yml", "alias.py"])
def test_named_examples(repo, path):
    assert fixer.edit_gate(repo, [{"path": path, "old": MARK, "new": "x"}]).accepted == []
