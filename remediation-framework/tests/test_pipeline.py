"""Integration tests against the seeded repos (real pip/npm installs from the hermetic mirror, mock LLM)."""
import pytest
from remediation.pipeline import run, Strategy, Ctx
from remediation.agents.llm import MockLLM
from conftest import REPOS


def go(ctx, repo, strat="resolver_agent", pack=True):
    return run(REPOS / repo, ctx, Strategy(strat, pack))


def gates(ev): return {g["name"]: g["status"] for g in ev["gates"]}


def test_pip_minor_fix_verified_high_confidence(ctx):
    ev = go(ctx, "py-yamlish")
    assert ev["outcome"] == "verified" and ev["versions"]["acme-yamlish"]["to"] == "1.0.1"
    assert set(gates(ev).values()) == {"pass"} and ev["confidence"].startswith("high")
    assert ev["first_party_files_changed"] == [] and "requirements.txt" in ev["changed_files"]


def test_npm_fix_verified_updates_lockfile_and_policy_skips_vulnerable_latest(ctx):
    ev = go(ctx, "npm-templ")
    assert ev["outcome"] == "verified" and ev["versions"]["acme-templ"]["to"] == "2.3.1"
    assert "2.3.1" in ev["changed_files"]["package-lock.json"] and "2.3.0" not in ev["changed_files"]["package-lock.json"]


def test_plain_bump_picks_vulnerable_latest_and_policy_gate_catches_it(ctx):
    ev = go(ctx, "npm-templ", "plain_bump")
    assert ev["versions"]["acme-templ"]["to"] == "2.4.0"
    g = gates(ev); assert g["policy"] == "fail" and ev["outcome"] == "failed"


def test_plain_bump_breaks_tests_and_delta_gate_catches_it(ctx):
    ev = go(ctx, "py-yamlish", "plain_bump")
    assert gates(ev)["test_delta"] == "fail" and ev["outcome"] == "failed"
    td = next(g for g in ev["gates"] if g["name"] == "test_delta")["detail"]
    assert td["lost"], "tests that passed at baseline must be reported as lost"


def test_major_bump_requires_approval_then_agent_fixes_with_low_confidence(ctx):
    ctx.approved_majors = set()
    ev = go(ctx, "npm-http-major")
    assert ev["outcome"] == "needs_approval" and ev["needs_approval_for"] == ["acme-http"] and "diff" in ev
    assert ev["diff"] == ""     # nothing was patched before approval
    ctx.approved_majors = {"acme-http"}
    ev = go(ctx, "npm-http-major")
    assert ev["outcome"] == "verified" and ev["confidence"].startswith("low") and ev["first_party_files_changed"] == ["index.js"]
    assert ev["agent"]["attempts"][0]["accepted"]


def test_without_pack_agent_cannot_fix_and_gate_fails(ctx):
    ev = go(ctx, "npm-http-major", pack=False)
    assert ev["outcome"] == "failed" and gates(ev)["test_delta"] == "fail"
    assert not ev["agent"]["attempts"][0]["accepted"]


def test_resolver_without_agent_fails_major_break(ctx):
    assert go(ctx, "npm-http-major", "resolver")["outcome"] == "failed"


def test_no_fix_known_is_reported_not_forced(ctx):
    ev = go(ctx, "py-nofix")
    assert ev["outcome"] == "no_fix_available" and ev["findings"][0]["fix_state"] == "no_fix_known" and ev["diff"] == ""


def test_red_baseline_is_unverifiable(ctx):
    ev = go(ctx, "py-red-baseline")
    assert ev["outcome"] == "unverifiable" and gates(ev)["test_delta"] == "unverifiable" and ev["confidence"].startswith("low")


def test_unsupported_stack_fails_gracefully(ctx, tmp_path):
    (tmp_path / "pubspec.yaml").write_text("name: x\n")
    ev = run(tmp_path, ctx, Strategy())
    assert ev["outcome"] == "failed" and "detect-only" in ev["error"] and ev["tier3_detected"][0]["ecosystem"] == "Pub"


def test_registry_outage_degrades_to_failed_not_crash(ctx):
    class Boom:
        def versions(self, *a): raise ConnectionError("registry down")
    ctx.registry = Boom()
    ev = go(ctx, "py-yamlish")
    assert ev["outcome"] == "failed" and "registry down" in ev["error"]


def test_clean_room_failure_is_a_labelled_gate_failure(ctx, tmp_path):
    import shutil
    shutil.copytree(REPOS / "py-yamlish", tmp_path / "r")
    ctx.registry_url = "http://127.0.0.1:1"        # nothing listens: baseline install cannot happen
    ev = run(tmp_path / "r", ctx, Strategy())
    assert ev["outcome"] == "unverifiable" and ev["reason"] == "baseline install failed"


def test_partial_remediation_defers_majors_but_fixes_the_rest(ctx, mirror, tmp_path):
    import json, subprocess, os, shutil
    r = tmp_path / "r"; r.mkdir()
    (r / "package.json").write_text(json.dumps({"name": "mix", "version": "1.0.0", "private": True, "scripts": {"test": "node --test"},
                                                 "dependencies": {"acme-templ": "2.3.0", "acme-http": "1.5.0"}}))
    (r / "index.test.js").write_text("const t=require('node:test');t('ok',()=>{});\n")
    e = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    subprocess.run(["npm", "install", "--package-lock-only", "--registry", mirror.url, "--no-audit", "--no-fund"], cwd=r, env=e, check=True, capture_output=True)
    (r / "package-lock.json").write_text((r / "package-lock.json").read_text().replace(mirror.url, "http://registry.mirror.local"))
    ctx.approved_majors = set()
    strict = run(r, ctx, Strategy("resolver", False))             # default policy: any pending major blocks the whole job
    assert strict["outcome"] == "needs_approval" and strict["needs_approval_for"] == ["acme-http"] and strict["also_fixable_without_approval"] == ["acme-templ"]
    ctx.policy.partial_on_major = True
    ev = run(r, ctx, Strategy("resolver", False))
    assert ev["outcome"] == "verified" and set(ev["versions"]) == {"acme-templ"} and ev["deferred_majors"] == ["acme-http"]
    assert "PARTIAL" in ev["confidence"] and "acme-http" in json.loads(ev["changed_files"]["package.json"])["dependencies"] and json.loads(ev["changed_files"]["package.json"])["dependencies"]["acme-http"] == "1.5.0"
    assert next(p for p in ev["plan"] if p["package"] == "acme-http")["deferred"] is True
    from remediation.evidence import render_markdown
    assert "PARTIAL fix" in render_markdown(ev, "j")


def test_calver_year_change_is_not_a_major_bump():
    from remediation import versions as V
    assert V.major_of("PyPI", "2024.8.30") == V.major_of("PyPI", "2026.10.18") and V.major_of("PyPI", "1.7.1") != V.major_of("PyPI", "2.15.0")
