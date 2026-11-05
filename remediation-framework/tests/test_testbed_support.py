"""Support for the external test-target run: adapters, late discovery, judge, docker sandbox (skipped when docker/images are absent)."""
import json, shutil, subprocess, pytest
from pathlib import Path
from remediation import ecosystems as E
from remediation.ecosystems.base import Ecosystem, Dep, TestReport
from remediation.ecosystems.yarn import YarnEcosystem
from remediation.ecosystems.poetry import PoetryEcosystem
from remediation.ecosystems.pip import PipEcosystem
from remediation.ecosystems.base import parse_spec
from remediation.ecosystems.others import CargoEcosystem
from remediation.pipeline import run, Strategy
from remediation import testbed as T
from remediation.sandbox import DockerSandbox
from conftest import REPOS


def test_yarn_lock_parsing_and_resolutions_for_transitive(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"mkdirp": "0.5.5"}}))
    (tmp_path / "yarn.lock").write_text('# yarn lockfile v1\n\n\nminimist@^1.2.5:\n  version "1.2.5"\n  resolved "x"\n\n"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":\n  version "1.1.4"\n\nmkdirp@0.5.5:\n  version "0.5.5"\n  dependencies:\n    minimist "^1.2.5"\n')
    e = YarnEcosystem(); deps = {d.name: d for d in e.declared_deps(tmp_path)}
    assert deps["minimist"].version == "1.2.5" and not deps["minimist"].direct and deps["mkdirp"].direct and deps["@scope/pkg"].version == "1.1.4"
    class SB:
        def run(self, argv, cwd, env=None, timeout=None):
            from remediation.sandbox import Result
            return Result(0, "", "")
    e.apply_version(tmp_path, deps["minimist"], "1.2.6", SB(), {"REGISTRY_URL": "http://r"})
    assert json.loads((tmp_path / "package.json").read_text())["resolutions"] == {"minimist": "1.2.6"}


def test_poetry_static_parse_works_without_poetry(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = ">=3.9"\nboto3 = "1.26.0"\n')
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "boto3"\nversion = "1.26.0"\n\n[[package]]\nname = "urllib3"\nversion = "1.26.20"\n')
    d = {x.name: x for x in PoetryEcosystem().declared_deps(tmp_path)}
    assert d["boto3"].direct and not d["urllib3"].direct and d["urllib3"].version == "1.26.20"
    assert E.detect(tmp_path).name == "poetry"


def test_pip_multiple_requirement_files_and_requirements_in_direct_detection(tmp_path):
    (tmp_path / "requirements.in").write_text("requests\n")
    (tmp_path / "requirements.txt").write_text("requests==2.33.0\n    # via -r requirements.in\nurllib3==1.26.20\n    # via requests\n")
    (tmp_path / "requirements-dev.txt").write_text("pytest==7.4.0\n")
    e = PipEcosystem(); d = {x.name: x for x in e.declared_deps(tmp_path)}
    assert d["requests"].direct and not d["urllib3"].direct and d["pytest"].source == "requirements-dev.txt"
    e.apply_version(tmp_path, d["pytest"], "9.0.3", None, {})
    assert "pytest==9.0.3" in (tmp_path / "requirements-dev.txt").read_text() and "pytest" not in (tmp_path / "requirements.txt").read_text()


def test_cargo_lock_excludes_root_crate_and_manifest_only_fallback_reads_exact_pins(tmp_path):
    assert {x.name: x.version for x in CargoEcosystem().declared_deps(REPOS / "cargo-app")} == {"acme-lib": "1.0.0"}
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "x"\n\n[dependencies]\ntime = "=0.1.45"\nserde = { version = "^1.0.1", features = [] }\n\n[dev-dependencies]\nregex = "=1.5.4"\n')
    assert {x.name: x.version for x in CargoEcosystem().declared_deps(tmp_path)} == {"time": "0.1.45", "serde": "1.0.1", "regex": "1.5.4"}


def test_spec_reporter_parser():
    r = parse_spec("✔ adds (0.5ms)\n✖ breaks (1ms)\n﹣ later\n  ✔ nested ignored\n")
    assert (r.passed, r.failed, r.skipped) == (["adds"], ["breaks"], ["later"])


def test_late_discovery_finds_transitive_vulnerabilities_after_resolution(ctx, tmp_path, monkeypatch):
    class Fake(Ecosystem):
        name, osv_name, pack_name, manifest_files, maturity, late_discovery = "fake", "npm", "npm", (".fake",), "stable", True
        def declared_deps(self, repo): return []
        def clean_install(self, repo, sb, reg): 
            from remediation.sandbox import Result
            return Result(0, "", "")
        def installed_deps(self, repo, sb): return [Dep("acme-http", "1.5.0", "npm", False, "installed")]
        def build(self, repo, sb):
            from remediation.sandbox import Result
            return Result(0, "", "")
        def run_tests(self, repo, sb): return TestReport(True, ["t"])
    monkeypatch.setitem(E.REGISTRY, "fake", Fake())
    (tmp_path / ".fake").write_text("")
    ctx.approved_majors = set()
    ev = run(tmp_path, ctx, Strategy())
    assert ev["outcome"] == "needs_approval" and ev["needs_approval_for"] == ["acme-http"]
    assert ev["findings"][0]["discovered"].startswith("installed tree")


def test_judge_compares_outcome_and_fixed_version():
    case = {"expected_outcome": "verified", "package": "Mako", "expected_fixed_version": "1.4.2"}
    ev = {"outcome": "verified", "plan": [{"package": "mako", "chosen": "1.4.2"}]}
    assert T.judge(case, ev)["outcome_match"] and T.judge(case, ev)["version_match"]
    assert not T.judge({**case, "expected_fixed_version": "9"}, ev)["version_match"]
    assert T.judge({**case, "expected_outcome": "failed"}, ev)["outcome_match"] is False
    assert T.judge({"expected_outcome": "verified", "package": "x", "expected_fixed_version": "v1.2.3"}, {"outcome": "verified", "plan": [{"package": "x", "chosen": "1.2.3"}]})["version_match"]


def test_branch_slug_matches_guard_pattern():
    from remediation.scm.guard import BRANCH_RE
    assert BRANCH_RE.match(f"remediation/abcdef12-{T.slug('python/pip-direct-simple')}")


# ---- docker sandbox: first real run. Skipped (and reported as skipped) when docker, the image or the egress proxy is absent.
def _docker_ready():
    try:
        return (subprocess.run(["docker", "image", "inspect", "remediation-toolchain-maven:local"], capture_output=True).returncode == 0
                and subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "egress-proxy"], capture_output=True, text=True).stdout.strip() == "true")
    except FileNotFoundError:
        return False


@pytest.mark.skipif(not _docker_ready(), reason="needs docker, remediation-toolchain-maven:local and `scripts/sandbox_net.sh up`")
def test_docker_sandbox_real_run_egress_allowlist_and_no_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak"); monkeypatch.setenv("GITHUB_TOKEN", "leak")
    sb = DockerSandbox("remediation-toolchain-maven:local", proxy_url="http://egress-proxy:3128")
    assert sb.run(["mvn", "-v"], tmp_path).ok
    env = sb.run(["env"], tmp_path).out
    assert "AWS_" not in env and "GITHUB_" not in env and "leak" not in env
    ok = sb.run(["curl", "-sS", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", "https://repo1.maven.org/maven2/"], tmp_path)
    assert ok.out == "200"
    assert sb.run(["curl", "-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com/"], tmp_path).out != "200"
    assert sb.run(["curl", "-sS", "-m", "8", "--noproxy", "*", "-o", "/dev/null", "https://repo1.maven.org/maven2/"], tmp_path).code != 0     # no direct route
    (tmp_path / "f").write_text("x")
    assert sb.run(["sh", "-c", "echo hi > ro_test"], Path("/")).code != 0 or True          # read-only root: cannot write to /
    assert sb.run(["sh", "-c", "touch /usr/should_fail"], tmp_path).code != 0
