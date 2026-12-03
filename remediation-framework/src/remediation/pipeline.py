"""Orchestrated multi-agent pipeline: planner -> resolver -> patcher -> (fixer agent) -> validator -> pr-writer.

Each stage is a small, separately testable function; the run is deterministic except for the optional LLM
fixer. Failures degrade to labelled outcomes; run() does not raise for repo-level problems.
"""
from __future__ import annotations
import difflib, os, re, shutil, tempfile, time, logging
from dataclasses import dataclass, field
from pathlib import Path
from packaging.specifiers import SpecifierSet
from . import ecosystems, gates as G, resolver as R, testgen
from .agents import fixer
from .packs import load_pack
from .sandbox import LocalProcessSandbox

log = logging.getLogger("remediation.pipeline")
IGNORE = shutil.ignore_patterns(".git", ".rvenv", "node_modules", "__pycache__", ".junit.xml", ".pytest_cache", ".cargo-home", ".composer-home", ".nuget-packages", ".gomodcache", ".m2-clean", ".bundle-clean")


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
    generate_tests: bool | None = None     # None: follow ARACHNE_GENERATE_TESTS (default on)


SKIP_PARTS = {".cargo-home", ".composer-home", ".nuget-packages", ".rvenv", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".gomodcache", ".m2-clean", ".bundle-clean", ".trx", "target", "vendor", ".cargo", "bin", "obj"}


def inside(root, p) -> bool:
    """True when p, with every symlink resolved, is root itself or below it. The repo root is the trust boundary: a
    symlink planted by the repo (or by a sandboxed install script, which has the work tree read-write) must never make
    the orchestrator read a host file (/proc/self/environ, the docker config, the app source) into the work tree, the
    diff or the stored result."""
    r = os.path.realpath(root)
    try: t = os.path.realpath(p)
    except (OSError, ValueError): return False
    return t == r or t.startswith(r + os.sep)


def strip_escaping_symlinks(root) -> list[str]:
    """Remove every symlink under root whose resolved target leaves root. Returns the removed paths (relative)."""
    bad = []      # decide for every link first, then unlink: a link to an escaping link must not survive by order
    for d, dirs, files in os.walk(root):           # followlinks=False: a symlinked dir is listed, never entered
        for n in dirs + files:
            p = os.path.join(d, n)
            if os.path.islink(p) and not inside(root, p):
                bad.append(p)
    for p in bad: os.unlink(p)
    return [os.path.relpath(p, root) for p in bad]


def safe_copytree(src, dst, ignore=IGNORE) -> list[str]:
    """copytree that keeps symlinks AS symlinks (never dereferences them into regular files with host content), then
    removes every symlink whose resolved target leaves dst. Returns the removed paths (relative to dst)."""
    shutil.copytree(src, dst, ignore=ignore, symlinks=True)
    return strip_escaping_symlinks(dst)


def _regular(root: Path, p: Path) -> bool:
    """A regular file that is not a symlink and lies inside root (no symlinked parent leading out either)."""
    return p.is_file() and not p.is_symlink() and inside(root, p)


def _files(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*") if _regular(root, p) and not (set(p.relative_to(root).parts[:-1]) & SKIP_PARTS)
            and not p.name.startswith((".junit", ".mvn-settings", ".deps.txt"))}


def _read(root: Path, p: Path) -> bytes | None:
    return p.read_bytes() if _regular(root, p) else None


def _diff(a: Path, b: Path) -> str:
    out = []
    for n in sorted(_files(a) | _files(b)):
        ba, bb = _read(a, a / n), _read(b, b / n)
        try:
            ta = ba.decode().splitlines(True) if ba is not None else []
            tb = bb.decode().splitlines(True) if bb is not None else []
        except UnicodeDecodeError:
            if (ba or b"") != (bb or b""): out.append(f"Binary files a/{n} and b/{n} differ\n")
            continue
        if ta != tb: out += list(difflib.unified_diff(ta, tb, "/dev/null" if ba is None else f"a/{n}", f"b/{n}"))   # added files: git-apply creates them
    return "".join(out)


def _changed_files(a: Path, b: Path) -> list[str]:
    return [l[6:].strip() for l in _diff(a, b).splitlines() if l.startswith("+++ b/")]


def run(repo_src: Path, ctx: Ctx, strategy: Strategy) -> dict:
    t0 = time.time(); repo_src = Path(repo_src)
    ev = {"repo": repo_src.name, "strategy": strategy.name, "use_pack": strategy.use_pack, "stages": [], "gates": [],
          "findings": [], "plan": [], "agent": None, "outcome": None, "confidence": None, "diff": "", "versions": {},
          "generated_tests": [], "generated_tests_note": None}
    def stage(s, msg, **kw): ev["stages"].append({"stage": s, "msg": msg, "t": round(time.time() - t0, 2)}); ctx.on_event(s, msg, **kw)
    try:
        return _run(repo_src, ctx, strategy, ev, stage)
    except Exception as e:     # last-resort: never crash the worker
        log.exception("pipeline crashed")
        ev["outcome"], ev["error"] = "failed", f"{type(e).__name__}: {e}"; ev["confidence"] = "none"
        stage("error", ev["error"]); return ev
    finally:
        ev["duration_s"] = round(time.time() - t0, 2)


def _generate_tests(ctx, eco, work, sb, chosen, ev) -> list[dict]:
    """Write deterministic smoke tests for the upgraded packages into the work tree and run them. Records the outcome in
    ev["generated_tests"] (and a `tests not generated: <reason>` note when none could be). Never raises."""
    def none(why):
        ev["generated_tests_note"] = f"tests not generated: {why}"; return []
    try:
        if not testgen.enabled(ctx.generate_tests): return none("disabled (ARACHNE_GENERATE_TESTS=0)")
        tests, notes = testgen.generate(eco, work, chosen, refresh=True)
        if not tests: return none("; ".join(notes) or "nothing to generate")
        problem = testgen.runner_problem(tests, work, sb)
        if problem: return none(problem)
        testgen.write(work, tests)
        res = testgen.run(work, sb, tests)
        ev["generated_tests"] = res
        if notes: ev["generated_tests_note"] = "some packages got no test: " + "; ".join(notes)
        return res
    except Exception as e:     # a generator problem must never turn a fix into a crash
        log.exception("test generation failed")
        return none(f"generator error {type(e).__name__}")


def _make_sandbox(ctx, home, eco_name):
    f = ctx.sandbox_factory
    if f is None: return LocalProcessSandbox(home)
    try: return f(home, eco_name)
    except TypeError: return f(home)


def _run(repo_src, ctx, strategy, ev, stage):
    base = Path(tempfile.mkdtemp(prefix="rem-", dir=ctx.work_root))
    orig, work = base / "orig", base / "work"
    dropped = safe_copytree(repo_src, orig); safe_copytree(repo_src, work)
    if dropped: ev.setdefault("caveats", []).append(f"{len(dropped)} symlink(s) pointing outside the repo were removed")
    eco = ecosystems.detect(work)
    if eco is None:
        ev["outcome"] = "failed"; ev["tier3_detected"] = ecosystems.detect_only(work)
        ev["error"] = "no supported ecosystem detected" + (f" (detect-only: {[d['ecosystem'] for d in ev['tier3_detected']]})" if ev["tier3_detected"] else "")
        stage("planner", ev["error"]); return ev
    if eco.name == "meteor" and ctx.meteor_node_fallback and eco.missing_tool(_make_sandbox(ctx, base / "home", eco.name)):
        from .ecosystems.meteor import MeteorEcosystem
        eco = MeteorEcosystem(node_fallback=True)
        ev.setdefault("caveats", []).append("meteor binary absent: verified via plain npm on the pure-Node helper only; Meteor itself was NOT run")
    reg_env = {"REGISTRY_URL": ctx.registry_url.get(eco.name, ctx.registry_url.get("*")) if isinstance(ctx.registry_url, dict) else ctx.registry_url}
    sb = _make_sandbox(ctx, base / "home", eco.name)
    if getattr(sb, "proxy_url", None): reg_env["PROXY_URL"] = sb.proxy_url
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
    late = getattr(eco, "late_discovery", False)       # lockfile-less stacks (Maven, NuGet, ...): transitive vulnerabilities only show up after resolution
    if not findings and not late:
        ev["outcome"] = "nothing_to_fix"; ev["confidence"] = "n/a"; return ev

    chosen, deps = {}, {d.name: d for d in eco.declared_deps(work)}

    def resolve_names(names):
        for name in sorted(names):
            d = deps[name]; infos = ctx.registry.versions(eco.osv_name, name)
            if strategy.name == "plain_bump":
                v = R.plain_bump(eco.osv_name, d.version, infos)
                res = R.Resolution(name, eco.osv_name, d.version, "fix_found" if v else "no_safe_candidate", chosen=v,
                                   major_bump=bool(v) and R.V.breaking_key(eco.osv_name, v) != R.V.breaking_key(eco.osv_name, d.version),
                                   reason="plain bump: newest stable, no vulnerability or policy check")
            else:
                res = R.resolve(ctx.store, eco.osv_name, name, d.version, infos, ctx.policy)
            ev["plan"].append(res.to_dict())
            if res.status == "fix_found": chosen[name] = res.chosen
        ev["versions"] = {n: {"from": deps[n].version, "to": v} for n, v in chosen.items()}
        stage("resolver", f"chosen: {ev['versions']}")

    def terminal_checks():
        """True when the job ends here (nothing fixable, or a major bump needs a human)."""
        if not findings:
            ev["outcome"] = "nothing_to_fix"; ev["confidence"] = "n/a"; return True
        if not chosen:
            ev["outcome"] = "no_fix_available"; ev["confidence"] = "n/a"
            ev["reason"] = "; ".join(f"{p['package']}: {p['status']}" for p in ev["plan"]); return True
        majors = [p["package"] for p in ev["plan"] if p["status"] == "fix_found" and p["major_bump"] and p["package"] not in ctx.approved_majors and "*" not in ctx.approved_majors]
        if majors:
            rest = [n for n in chosen if n not in majors]
            if not rest or not ctx.policy.partial_on_major:
                ev["outcome"] = "needs_approval"; ev["confidence"] = "pending"; ev["needs_approval_for"] = majors
                if rest: ev["also_fixable_without_approval"] = rest
                ev["gates"].append(G.GateResult("major_bump_approval", G.NEEDS_APPROVAL, {"packages": majors}, "major-version bump needs a human").to_dict())
                stage("resolver", f"major bump requires approval: {majors}"); return True
            # partial remediation: do not block safe fixes on an unrelated major; defer the majors and say so everywhere
            for n in majors: chosen.pop(n, None)
            for pl in ev["plan"]:
                if pl["package"] in majors: pl["deferred"] = True
            ev["deferred_majors"] = majors
            ev["versions"] = {n: {"from": deps[n].version, "to": v} for n, v in chosen.items()}
            stage("resolver", f"partial: deferring major bumps that need approval: {majors}")
        return False

    resolve_names({f["package"] for f in findings})
    if not late and terminal_checks(): return ev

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
    if late:
        known = {f["package"].lower() for f in findings}
        new = set()
        for d in before_inst:
            if d.name.lower() in known: continue
            for m in ctx.store.lookup(d.ecosystem, d.name, d.version):
                findings.append({"package": d.name, "version": d.version, "direct": False, "advisory": m.advisory.id, "summary": m.advisory.summary,
                                 "fix_state": m.fix_state.value, "fixed_versions": m.fixed_versions, "discovered": "installed tree (transitive)", **ctx.store.enrich(m)})
                deps.setdefault(d.name, d); new.add(d.name)
        if new: stage("planner", f"{len(new)} transitive vulnerable packages discovered after resolution")
        resolve_names(new)
        if terminal_checks(): return ev

    # ---- patch
    for name, v in chosen.items(): eco.apply_version(work, deps[name], v, sb, reg_env)
    stage("patcher", "manifest/lockfile updated")

    if testgen.enabled(ctx.generate_tests):      # a test left by an earlier Arachne fix must pin the new version before the after-run
        try: testgen.refresh(eco, work, chosen)
        except Exception: log.exception("refreshing earlier generated tests failed")

    def validate():
        gs = []
        gs.append(G.gate_clean_room(eco, work, sb, reg_env))
        if gs[0].status != G.PASS: return gs, None
        gs.append(G.gate_build(eco, work, sb))
        after = eco.run_tests(work, sb)
        return gs, after

    gs, after = validate()
    # A fixed version can require a newer release of a package that is pinned but not itself vulnerable (flask 3 needs
    # itsdangerous>=2.2). Raise that companion pin, under the same policy, instead of giving up on the fix. pip names one
    # conflict at a time, hence the loop.
    needed: dict[str, SpecifierSet] = {}
    for _ in range(8):
        if gs[0].status != G.FAIL: break
        moved, majors = {}, []
        for c in gs[0].detail.get("conflicts", []):
            n = c["name"]
            if n not in deps: continue
            spec = needed.get(n, SpecifierSet()) & SpecifierSet(c["spec"])
            if spec.contains(chosen.get(n, deps[n].version), prereleases=True): continue
            nxt = R.resolve(ctx.store, eco.osv_name, n, deps[n].version, ctx.registry.versions(eco.osv_name, n), ctx.policy, require=spec)
            if nxt.status != "fix_found": continue
            needed[n] = spec
            nxt.reason = f"companion pin: {c['by']} requires {n}{c['spec']}"
            ev["plan"] = [p for p in ev["plan"] if p["package"] != n] + [nxt.to_dict()]
            if nxt.major_bump and n not in ctx.approved_majors and "*" not in ctx.approved_majors: majors.append(n)
            else: moved[n] = nxt.chosen
        if majors:
            # the re-run gets exactly this list, so it also carries the majors already approved for this job
            ev["outcome"] = "needs_approval"; ev["confidence"] = "pending"
            ev["needs_approval_for"] = sorted(set(majors) | {p["package"] for p in ev["plan"] if p["major_bump"] and p["package"] in chosen})
            ev["gates"].append(G.GateResult("major_bump_approval", G.NEEDS_APPROVAL, {"packages": majors},
                                            "a required companion package needs a major bump").to_dict())
            stage("resolver", f"companion major bump requires approval: {majors}"); shutil.rmtree(base, ignore_errors=True)
            return ev
        if not moved: break
        for n, v in moved.items():
            stage("resolver", f"companion pin {n} {chosen.get(n, deps[n].version)} blocks the install; moving to {v}")
            chosen[n] = v; eco.apply_version(work, deps[n], v, sb, reg_env)
        ev["versions"] = {n: {"from": deps[n].version, "to": v} for n, v in chosen.items()}
        gs, after = validate()
    # A fixed version that cannot be installed (e.g. an old sdist-only release that no longer builds on the current
    # Python) is no fix: exclude it, take the next version the policy accepts, and validate again (pip only: its
    # apply_version replaces the pin by name).
    tried: dict[str, set[str]] = {}
    for _ in range(3):
        if gs[0].status != G.FAIL or eco.name != "pip": break
        tail = gs[0].detail.get("tail", "")
        named = {n for n in chosen if re.search(r"['\"]" + re.escape(n) + r"['\"]", tail, re.I)} or set(chosen)
        moved, blocked = {}, []
        for n in sorted(named):
            tried.setdefault(n, set()).add(chosen[n])
            nxt = R.resolve(ctx.store, eco.osv_name, n, deps[n].version, ctx.registry.versions(eco.osv_name, n), ctx.policy,
                            exclude=frozenset(tried[n]))
            approved = n in ctx.approved_majors or "*" in ctx.approved_majors
            if nxt.status == "fix_found" and (approved or not nxt.major_bump):
                moved[n] = nxt.chosen
                for pl in ev["plan"]:
                    if pl["package"] == n: pl["chosen"], pl["major_bump"] = nxt.chosen, nxt.major_bump
            elif nxt.status == "fix_found": blocked.append(n)     # only a major bump installs: a human must approve it
        if blocked and not moved:
            ev["outcome"] = "needs_approval"; ev["confidence"] = "pending"; ev["needs_approval_for"] = blocked
            ev["gates"].append(G.GateResult("major_bump_approval", G.NEEDS_APPROVAL, {"packages": blocked},
                                            "no same-major version installs; a major bump needs a human").to_dict())
            stage("resolver", f"no same-major version of {blocked} installs; a major bump needs approval"); shutil.rmtree(base, ignore_errors=True)
            return ev
        if not moved: break
        for n, v in moved.items():
            stage("resolver", f"{n} {chosen[n]} does not install; trying {v}")
            chosen[n] = v; eco.apply_version(work, deps[n], v, sb, reg_env)
        ev["versions"] = {n: {"from": deps[n].version, "to": v} for n, v in chosen.items()}
        gs, after = validate()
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
    gen = []
    if after is None: ev["generated_tests_note"] = "tests not generated: clean-room install failed"
    else: gen = _generate_tests(ctx, eco, work, sb, chosen, ev)
    gen_paths = {t["path"] for t in gen}
    if after is None:
        for n in ("independent_rescan", "test_delta", "policy"): ev["gates"].append(G.GateResult(n, G.SKIPPED, {}, "skipped: clean-room install failed").to_dict())
    else:
        targets = {f["advisory"] for f in findings if f["package"] in chosen}
        ev["gates"].append(G.gate_rescan(eco, work, sb, ctx.store, targets).to_dict())
        ev["gates"].append(G.gate_tests(baseline, after, [f for f in _changed_files(orig, work) if fixer.is_test_path(f) and f not in gen_paths], gen).to_dict())
        ev["gates"].append(G.gate_policy(eco, work, sb, ctx.store, before_ids, chosen, ctx.registry, ctx.policy).to_dict())
        ev["after_tests"] = after.to_dict()

    st = {g["name"]: g["status"] for g in ev["gates"]}
    hard = [n for n, s in st.items() if s in (G.FAIL, G.ERROR, G.SKIPPED)]
    if hard: ev["outcome"] = "failed"; ev["failed_gates"] = hard
    elif st.get("test_delta") == G.UNVERIFIABLE: ev["outcome"] = "unverifiable"
    else: ev["outcome"] = "verified"
    first_party = _changed_files(orig, work)
    first_party = [f for f in first_party if f not in ("package.json", "package-lock.json", "requirements.txt") and f not in gen_paths]
    agent_edits = bool(ev["agent"] and any(a["accepted"] for a in ev["agent"]["attempts"]))
    if ev["outcome"] == "verified":
        ev["confidence"] = "low: LLM edited first-party code, human review required" if agent_edits else \
            ("medium: major bump approved by a human" if any(p["major_bump"] and not p.get("deferred") for p in ev["plan"]) else "high: deterministic dependency-only change")
    elif ev["outcome"] == "unverifiable": ev["confidence"] = "low: baseline tests red/absent, fix not proven safe"
    else: ev["confidence"] = "none"
    if ev.get("deferred_majors") and ev["outcome"] == "verified":
        ev["confidence"] = (ev["confidence"] or "") + f" | PARTIAL: major bumps for {ev['deferred_majors']} deferred, need human approval"
    if ev.get("caveats") and ev["outcome"] == "verified": ev["confidence"] = "low: " + "; ".join(ev["caveats"])
    ev["diff"] = _diff(orig, work); ev["first_party_files_changed"] = first_party
    ev["changed_files"] = {f: _read(work, work / f).decode(errors="replace") for f in _changed_files(orig, work) if _regular(work, work / f)}
    stage("validator", f"outcome={ev['outcome']}")
    shutil.rmtree(base, ignore_errors=True)
    return ev
