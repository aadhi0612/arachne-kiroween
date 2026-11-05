"""Orchestrated multi-agent pipeline: planner -> resolver -> patcher -> (fixer agent) -> validator -> pr-writer.

Each stage is a small, separately testable function; the run is deterministic except for the optional LLM
fixer. Failures degrade to labelled outcomes; run() does not raise for repo-level problems.
"""
from __future__ import annotations
import difflib, shutil, tempfile, time, logging
from dataclasses import dataclass, field
from pathlib import Path
from . import ecosystems, gates as G, resolver as R
from .agents import fixer
from .packs import load_pack
from .sandbox import LocalProcessSandbox

log = logging.getLogger("remediation.pipeline")
IGNORE = shutil.ignore_patterns(".git", ".rvenv", "node_modules", "__pycache__", ".junit.xml", ".pytest_cache")


@dataclass
class Strategy:
    name: str = "resolver"          # plain_bump | resolver | resolver_agent
    use_pack: bool = True
    max_agent_attempts: int = 2


@dataclass
class Ctx:
    store: object
    registry: object
    registry_url: str
    kb_root: Path
    llm: object = None
    policy: R.Policy = field(default_factory=R.Policy)
    work_root: Path | None = None
    approved_majors: set = field(default_factory=set)
    meteor_node_fallback: bool = False
    on_event: callable = lambda stage, msg, **kw: None
    sandbox_factory: callable = None


def _diff(a: Path, b: Path) -> str:
    out = []
    names = sorted({str(p.relative_to(a)) for p in a.rglob("*") if p.is_file()} | {str(p.relative_to(b)) for p in b.rglob("*") if p.is_file()})
    for n in names:
        if any(x in n for x in (".rvenv", "node_modules", "__pycache__", ".junit", ".pytest_cache")): continue
        pa, pb = a / n, b / n
        ta = pa.read_text().splitlines(True) if pa.exists() else []
        tb = pb.read_text().splitlines(True) if pb.exists() else []
        if ta != tb: out += list(difflib.unified_diff(ta, tb, f"a/{n}", f"b/{n}"))
    return "".join(out)


def _changed_files(a: Path, b: Path) -> list[str]:
    return [l[6:].strip() for l in _diff(a, b).splitlines() if l.startswith("+++ b/")]


def run(repo_src: Path, ctx: Ctx, strategy: Strategy) -> dict:
    t0 = time.time(); repo_src = Path(repo_src)
    ev = {"repo": repo_src.name, "strategy": strategy.name, "use_pack": strategy.use_pack, "stages": [], "gates": [],
          "findings": [], "plan": [], "agent": None, "outcome": None, "confidence": None, "diff": "", "versions": {}}
    def stage(s, msg, **kw): ev["stages"].append({"stage": s, "msg": msg, "t": round(time.time() - t0, 2)}); ctx.on_event(s, msg, **kw)
    try:
        return _run(repo_src, ctx, strategy, ev, stage)
    except Exception as e:     # last-resort: never crash the worker
        log.exception("pipeline crashed")
        ev["outcome"], ev["error"] = "failed", f"{type(e).__name__}: {e}"; ev["confidence"] = "none"
        stage("error", ev["error"]); return ev
    finally:
        ev["duration_s"] = round(time.time() - t0, 2)


def _run(repo_src, ctx, strategy, ev, stage):
    base = Path(tempfile.mkdtemp(prefix="rem-", dir=ctx.work_root))
    orig, work = base / "orig", base / "work"
    shutil.copytree(repo_src, orig, ignore=IGNORE); shutil.copytree(repo_src, work, ignore=IGNORE)
    sb = (ctx.sandbox_factory or (lambda h: LocalProcessSandbox(h)))(base / "home")
    eco = ecosystems.detect(work)
    if eco is None:
        ev["outcome"] = "failed"; ev["tier3_detected"] = ecosystems.detect_only(work)
        ev["error"] = "no supported ecosystem detected" + (f" (detect-only: {[d['ecosystem'] for d in ev['tier3_detected']]})" if ev["tier3_detected"] else "")
        stage("planner", ev["error"]); return ev
    if eco.name == "meteor" and ctx.meteor_node_fallback and eco.missing_tool():
        from .ecosystems.meteor import MeteorEcosystem
        eco = MeteorEcosystem(node_fallback=True)
        ev.setdefault("caveats", []).append("meteor binary absent: verified via plain npm on the pure-Node helper only; Meteor itself was NOT run")
    reg_env = {"REGISTRY_URL": ctx.registry_url.get(eco.name, ctx.registry_url.get("*")) if isinstance(ctx.registry_url, dict) else ctx.registry_url}
    stage("planner", f"ecosystem={eco.name}")
    if hasattr(eco, "uncovered"):
        ev["not_covered"] = eco.uncovered(work)
    pack = load_pack(ctx.kb_root, eco.pack_name) if strategy.use_pack else None

    findings = []
    for d in eco.declared_deps(work):
        for m in ctx.store.lookup(d.ecosystem, d.name, d.version):
            enr = ctx.store.enrich(m)
            findings.append({"package": d.name, "version": d.version, "direct": d.direct, "advisory": m.advisory.id,
                             "summary": m.advisory.summary, "fix_state": m.fix_state.value, "fixed_versions": m.fixed_versions, **enr})
    ev["findings"] = findings
    stage("planner", f"{len(findings)} findings")
    if not findings:
        ev["outcome"] = "nothing_to_fix"; ev["confidence"] = "n/a"; return ev

    # ---- plan / resolve
    chosen, deps = {}, {d.name: d for d in eco.declared_deps(work)}
    for name in sorted({f["package"] for f in findings}):
        d = deps[name]; infos = ctx.registry.versions(eco.osv_name, name)
        if strategy.name == "plain_bump":
            v = R.plain_bump(eco.osv_name, d.version, infos)
            res = R.Resolution(name, eco.osv_name, d.version, "fix_found" if v else "no_safe_candidate", chosen=v,
                               major_bump=bool(v) and R.V.major_of(eco.osv_name, v) != R.V.major_of(eco.osv_name, d.version),
                               reason="plain bump: newest stable, no vulnerability or policy check")
        else:
            res = R.resolve(ctx.store, eco.osv_name, name, d.version, infos, ctx.policy)
        ev["plan"].append(res.to_dict())
        if res.status == "fix_found": chosen[name] = res.chosen
    ev["versions"] = {n: {"from": deps[n].version, "to": v} for n, v in chosen.items()}
    stage("resolver", f"chosen: {ev['versions']}")
    if not chosen:
        ev["outcome"] = "no_fix_available"; ev["confidence"] = "n/a"
        ev["reason"] = "; ".join(f"{p['package']}: {p['status']}" for p in ev["plan"]); return ev
    majors = [p["package"] for p in ev["plan"] if p["status"] == "fix_found" and p["major_bump"] and p["package"] not in ctx.approved_majors and "*" not in ctx.approved_majors]
    if majors:
        ev["outcome"] = "needs_approval"; ev["confidence"] = "pending"; ev["needs_approval_for"] = majors
        ev["gates"].append(G.GateResult("major_bump_approval", G.NEEDS_APPROVAL, {"packages": majors}, "major-version bump needs a human").to_dict())
        stage("resolver", f"major bump requires approval: {majors}"); return ev

    # ---- baseline (driver scan = declared deps; baseline tests; baseline installed inventory)
    g = G.gate_clean_room(eco, work, sb, reg_env)
    if g.status != G.PASS:
        ev["gates"].append(g.to_dict() | {"phase": "baseline"}); ev["outcome"] = "unverifiable"
        ev["confidence"] = "none"; ev["reason"] = "baseline install failed"; stage("validator", "baseline install failed"); return ev
    baseline = eco.run_tests(work, sb)
    before_inst = eco.installed_deps(work, sb)
    before_ids = {m.advisory.id for d in before_inst for m in ctx.store.lookup(d.ecosystem, d.name, d.version)}
    ev["baseline_tests"] = baseline.to_dict()
    stage("validator", f"baseline tests: {len(baseline.passed)} pass / {len(baseline.failed)} fail / {len(baseline.skipped)} skip")

    # ---- patch
    for name, v in chosen.items(): eco.apply_version(work, deps[name], v, sb, reg_env)
    stage("patcher", "manifest/lockfile updated")

    def validate():
        gs = []
        gs.append(G.gate_clean_room(eco, work, sb, reg_env))
        if gs[0].status != G.PASS: return gs, None
        gs.append(G.gate_build(eco, work, sb))
        after = eco.run_tests(work, sb)
        return gs, after

    gs, after = validate()
    [f for f in _changed_files(orig, work) if fixer.is_test_path(f)]
    needs_agent = strategy.name == "resolver_agent" and ctx.llm is not None and after is not None and \
        (gs[1].status != G.PASS or after.failed)
    attempts = 0
    while needs_agent and attempts < strategy.max_agent_attempts:
        attempts += 1
        log_txt = gs[1].detail.get("tail", "") + "\n" + (after.raw_tail if after else "")
        prop = fixer.propose(ctx.llm, work, log_txt + "\n" + "\n".join(after.failed), pack.context_for(next(iter(chosen)), next(iter(chosen.values()))) if pack else "", [f"{n}->{v}" for n, v in chosen.items()])
        dec = fixer.edit_gate(work, prop["edits"])
        ev["agent"] = (ev["agent"] or {"attempts": []})
        ev["agent"]["attempts"].append({"explanation": prop["explanation"], "accepted": dec.accepted, "rejected": dec.rejected, "injection_signals": prop["injection_signals"]})
        stage("fixer", f"attempt {attempts}: {len(dec.accepted)} edits accepted, {len(dec.rejected)} rejected")
        if not dec.accepted: break
        fixer.apply(work, dec.accepted)
        gs, after = validate()
        needs_agent = after is not None and (gs[1].status != G.PASS or after.failed)
    ev["agent_used"] = attempts > 0

    ev["gates"] += [g.to_dict() for g in gs]
    if after is None:
        for n in ("independent_rescan", "test_delta", "policy"): ev["gates"].append(G.GateResult(n, G.SKIPPED, {}, "skipped: clean-room install failed").to_dict())
    else:
        targets = {f["advisory"] for f in findings if f["package"] in chosen}
        ev["gates"].append(G.gate_rescan(eco, work, sb, ctx.store, targets).to_dict())
        ev["gates"].append(G.gate_tests(baseline, after, [f for f in _changed_files(orig, work) if fixer.is_test_path(f)]).to_dict())
        ev["gates"].append(G.gate_policy(eco, work, sb, ctx.store, before_ids, chosen, ctx.registry, ctx.policy).to_dict())
        ev["after_tests"] = after.to_dict()

    st = {g["name"]: g["status"] for g in ev["gates"]}
    hard = [n for n, s in st.items() if s in (G.FAIL, G.ERROR, G.SKIPPED)]
    if hard: ev["outcome"] = "failed"; ev["failed_gates"] = hard
    elif st.get("test_delta") == G.UNVERIFIABLE: ev["outcome"] = "unverifiable"
    else: ev["outcome"] = "verified"
    first_party = _changed_files(orig, work)
    first_party = [f for f in first_party if f not in ("package.json", "package-lock.json", "requirements.txt")]
    agent_edits = bool(ev["agent"] and any(a["accepted"] for a in ev["agent"]["attempts"]))
    if ev["outcome"] == "verified":
        ev["confidence"] = "low: LLM edited first-party code, human review required" if agent_edits else \
            ("medium: major bump approved by a human" if any(p["major_bump"] for p in ev["plan"]) else "high: deterministic dependency-only change")
    elif ev["outcome"] == "unverifiable": ev["confidence"] = "low: baseline tests red/absent, fix not proven safe"
    else: ev["confidence"] = "none"
    if ev.get("caveats") and ev["outcome"] == "verified": ev["confidence"] = "low: " + "; ".join(ev["caveats"])
    ev["diff"] = _diff(orig, work); ev["first_party_files_changed"] = first_party
    ev["changed_files"] = {f: (work / f).read_text() for f in _changed_files(orig, work) if (work / f).is_file()}
    stage("validator", f"outcome={ev['outcome']}")
    shutil.rmtree(base, ignore_errors=True)
    return ev
