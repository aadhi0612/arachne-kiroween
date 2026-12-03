"""Validation gates. Every gate returns a labelled GateResult and never raises: failures become status=error."""
from __future__ import annotations
import datetime as dt, functools, traceback
from dataclasses import dataclass, field

PASS, FAIL, UNVERIFIABLE, NEEDS_APPROVAL, ERROR, SKIPPED = "pass", "fail", "unverifiable", "needs_approval", "error", "skipped"


@dataclass
class GateResult:
    name: str
    status: str
    detail: dict = field(default_factory=dict)
    summary: str = ""
    def to_dict(self): return self.__dict__.copy()


def graceful(name):
    def deco(fn):
        @functools.wraps(fn)
        def w(*a, **k):
            try: return fn(*a, **k)
            except Exception as e:   # graceful failure for every gate
                return GateResult(name, ERROR, {"exception": type(e).__name__, "trace_tail": traceback.format_exc()[-400:]}, f"gate crashed: {e}")
        return w
    return deco


@graceful("clean_room_reinstall")
def gate_clean_room(eco, repo, sb, reg_env):
    missing = eco.missing_tool(sb)
    if missing:
        return GateResult("clean_room_reinstall", UNVERIFIABLE, {"reason": missing}, f"cannot verify: {missing}")
    r = eco.clean_install(repo, sb, reg_env)
    detail = {"exit": r.code, "tail": (r.out + r.err)[-400:]}
    if not r.ok and hasattr(eco, "install_conflicts"):
        conflicts = eco.install_conflicts(r.out + r.err)
        if conflicts: detail["conflicts"] = conflicts
    return GateResult("clean_room_reinstall", PASS if r.ok else FAIL, detail,
                      "fresh install from lockfile via registry mirror")


@graceful("build")
def gate_build(eco, repo, sb):
    r = eco.build(repo, sb)
    return GateResult("build", PASS if r.ok else FAIL, {"exit": r.code, "tail": (r.out + r.err)[-400:]},
                      "build/compile (NOT a quality signal on its own)")


@graceful("independent_rescan")
def gate_rescan(eco, repo, sb, store, targets: set[str]):
    """Independent of the driver: the fix was chosen from manifest/lock declarations; this scans the *installed*
    inventory (pip list / npm ls of the clean-room tree) and re-matches it against the vuln store."""
    inst = eco.installed_deps(repo, sb)
    remaining, all_vulns = [], []
    for d in inst:
        for m in store.lookup(d.ecosystem, d.name, d.version):
            row = {"package": d.name, "version": d.version, "advisory": m.advisory.id}
            all_vulns.append(row)
            if m.advisory.id in targets: remaining.append(row)
    return GateResult("independent_rescan", PASS if not remaining else FAIL,
                      {"installed_count": len(inst), "target_advisories_remaining": remaining, "all_vulns_after": all_vulns,
                       "path": "installed inventory, not manifest"}, "re-scan of installed tree")


@graceful("test_delta")
def gate_tests(baseline, after, test_files_changed: list[str], generated: list[dict] | None = None):
    """Baseline-vs-after on the repo's own tests, plus the generated smoke tests: every generated test must pass
    (a skipped one proves nothing but does not fail), and a failing one fails the gate naming its file."""
    res = _gate_tests(baseline, after, test_files_changed)
    if not generated: return res
    bad = [g["path"] for g in generated if g.get("state") == "failed"]
    ok = sum(1 for g in generated if g.get("state") == "passed")
    res.detail["generated"] = {"passed": ok, "failed": bad, "skipped": [g["path"] for g in generated if g.get("state") == "skipped"]}
    if bad:
        res.status = FAIL
        res.detail.setdefault("problems", []).append("generated test failed: " + ", ".join(bad))
        res.summary = "generated test failed: " + ", ".join(bad)
    elif ok: res.summary += f"; {ok} generated smoke test(s) passed"
    return res


def _gate_tests(baseline, after, test_files_changed):
    if not baseline.ran or baseline.total == 0 or baseline.failed:
        why = "no tests found" if baseline.total == 0 else f"baseline red: {len(baseline.failed)} failing"
        if not baseline.ran: why = "tests did not run at baseline"
        lost0 = sorted(set(baseline.passed) - set(after.passed))
        if lost0:    # even with a red baseline, newly broken tests are a hard failure
            return GateResult("test_delta", FAIL, {"baseline": baseline.to_dict(), "after": after.to_dict(), "lost": lost0,
                              "problems": [f"{len(lost0)} previously-passing tests broke (baseline was also red)"]}, "regression despite red baseline")
        return GateResult("test_delta", UNVERIFIABLE, {"baseline": baseline.to_dict(), "after": after.to_dict(), "reason": why},
                          "baseline tests red/absent: result cannot prove the fix is safe")
    lost = sorted(set(baseline.passed) - set(after.passed))
    newly_skipped = sorted(set(after.skipped) - set(baseline.skipped))
    probs = []
    if not after.ran: probs.append("tests did not run after fix")
    if after.failed: probs.append(f"{len(after.failed)} failing after fix")
    if lost: probs.append(f"{len(lost)} previously-passing tests no longer pass (failed/missing/deleted)")
    if newly_skipped: probs.append("tests newly skipped")
    if after.total < baseline.total: probs.append(f"test count dropped {baseline.total}->{after.total}")
    if test_files_changed: probs.append("test files were modified: " + ",".join(test_files_changed))
    return GateResult("test_delta", FAIL if probs else PASS,
                      {"baseline": {"passed": len(baseline.passed), "failed": len(baseline.failed), "skipped": len(baseline.skipped)},
                       "after": {"passed": len(after.passed), "failed": len(after.failed), "skipped": len(after.skipped)},
                       "lost": lost, "newly_skipped": newly_skipped, "problems": probs}, "baseline vs after, with deleted/skipped guard")


@graceful("policy")
def gate_policy(eco, repo, sb, store, before_vuln_ids: set[str], chosen: dict, registry, policy, now=None):
    """No new vulnerable version introduced; cooldown and provenance of every version we moved to."""
    now = now or dt.datetime.now(dt.timezone.utc)
    inst = eco.installed_deps(repo, sb); problems = []
    for d in inst:
        for m in store.lookup(d.ecosystem, d.name, d.version):
            if m.advisory.id not in before_vuln_ids:
                problems.append(f"new vulnerable version introduced: {d.name}@{d.version} ({m.advisory.id})")
    for name, ver in chosen.items():
        info = next((i for i in registry.versions(eco.osv_name, name) if i.version == ver), None)
        if info is None: problems.append(f"{name}@{ver} not found in registry metadata"); continue
        if info.published_at and (now - info.published_at).days < policy.cooldown_days: problems.append(f"{name}@{ver} inside cooldown")
        if policy.require_provenance and not info.provenance: problems.append(f"{name}@{ver} lacks provenance")
    return GateResult("policy", FAIL if problems else PASS, {"problems": problems, "cooldown_days": policy.cooldown_days,
                      "require_provenance": policy.require_provenance}, "supply-chain policy check")
