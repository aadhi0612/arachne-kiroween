"""Meteor adapter. The real `meteor` binary is NOT available here: flow is tested through a shim that forwards `meteor npm ...` to npm
and records every invocation so we can assert `meteor run` is never called."""
import os, stat, pytest
from remediation.pipeline import run, Strategy
from remediation.ecosystems import detect
from remediation.ecosystems.meteor import MeteorEcosystem
from remediation.packs import load_pack
from conftest import REPOS, KB


@pytest.fixture()
def shim(tmp_path, monkeypatch):
    d = tmp_path / "bin"; d.mkdir(); log = tmp_path / "meteor.log"
    s = d / "meteor"
    s.write_text(f'#!/bin/sh\necho "$@" >> {log}\nif [ "$1" = npm ]; then shift; exec npm "$@"; fi\necho "shim: unsupported $*" >&2; exit 2\n')
    s.chmod(s.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{d}:{os.environ['PATH']}")
    return log


def test_detection_by_dot_meteor_dir_beats_plain_npm():
    assert detect(REPOS / "meteor-app").name == "meteor" and detect(REPOS / "npm-templ").name == "npm"


def test_atmosphere_packages_reported_not_silently_ignored():
    u = MeteorEcosystem().uncovered(REPOS / "meteor-app")
    assert {x["package"] for x in u} == {"accounts-password", "meteor-base", "mongo"} and all("not covered" in x["reason"] for x in u)


def test_missing_meteor_binary_makes_the_gate_unverifiable(ctx, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")                   # no meteor, and no npm either
    monkeypatch.setattr("shutil.which", lambda n: None)
    ev = run(REPOS / "meteor-app", ctx, Strategy())
    assert ev["outcome"] == "unverifiable" and ev["reason"] == "baseline install failed"
    g = ev["gates"][0]
    assert g["status"] == "unverifiable" and "meteor binary not installed" in g["detail"]["reason"]
    assert ev["not_covered"], "Atmosphere report still produced"


def test_meteor_flow_with_shim_verified_and_never_runs_dev_server(ctx, shim):
    ev = run(REPOS / "meteor-app", ctx, Strategy("resolver", True))
    assert ev["outcome"] == "verified", [g for g in ev["gates"] if g["status"] != "pass"]
    assert ev["versions"]["acme-templ"]["to"] == "2.3.1" and "2.3.1" in ev["changed_files"]["package-lock.json"]
    calls = shim.read_text().splitlines()
    assert any(c.startswith("npm ci") for c in calls) and any(c.startswith("npm install") for c in calls) and any(c.startswith("npm test") for c in calls)
    assert not any(c.split()[0] == "run" for c in calls), "meteor run must never be used as a gate"
    assert len(ev["not_covered"]) == 3


def test_meteor_pack_loads():
    p = load_pack(KB, "meteor")
    assert p and "meteor run" in p.skill_md and p.data["test_command"] == "meteor npm test"
