"""Run the platform against the external test-target repo (46 cases + EXPECTED.json) and compare outcomes.

Deterministic resolver + MOCK LLM only (no model credentials exist here). Real registries (PyPI, npm, Go proxy, ...) and live OSV queries.
Writes to GitHub only with --live, only through the guarded adapter (repo allowlist, remediation/ branches, write and PR caps).
"""
from __future__ import annotations
import json, re, subprocess, time, uuid
from pathlib import Path
from .agents.llm import MockLLM
from .evidence import render_markdown
from .pipeline import Ctx, Strategy, run
from .registry import MultiRegistry
from .resolver import Policy
from .scm.github import GitHubAdapter
from .scm.guard import GuardViolation
from .vulndb.providers import OSVLiveProvider
from .vulndb.store import VulnStore

REAL_REGISTRIES = {"pip": "https://pypi.org", "poetry": "https://pypi.org", "npm": "https://registry.npmjs.org", "yarn": "https://registry.npmjs.org",
                   "meteor": "https://registry.npmjs.org", "go": "https://proxy.golang.org"}
ALLOWED_REPO = "aadhi0612/vulnerabilities"


def slug(path: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", Path(path).name.lower()).strip("-.")[:50]


def judge(case: dict, ev: dict) -> dict:
    exp, got = case["expected_outcome"], ev.get("outcome")
    chosen = {p["package"].lower(): p.get("chosen") for p in ev.get("plan", [])}
    exp_ver = case.get("expected_fixed_version")
    ver_match = None
    if exp_ver:
        c = chosen.get(case["package"].lower())
        ver_match = (c is not None and c.lstrip("v") == exp_ver.lstrip("v"))
    return {"outcome_match": got == exp, "version_match": ver_match, "expected": exp, "got": got, "expected_version": exp_ver,
            "chosen": chosen.get(case["package"].lower())}


def run_cases(testbed: Path, expected: Path, kb: Path, *, only: str | None = None, approve_majors: bool = False, partial: bool = False, osv_live: bool = True,
              work_root: Path | None = None, sandbox_factory=None, on_case=lambda *a: None) -> list[dict]:
    cases = json.loads(Path(expected).read_text())["cases"]
    store = VulnStore.load(kb, providers=[OSVLiveProvider()] if osv_live else [])
    ctx = Ctx(store, MultiRegistry(), REAL_REGISTRIES, kb, MockLLM(), Policy(partial_on_major=partial), work_root, {"*"} if approve_majors else set(), meteor_node_fallback=True, sandbox_factory=sandbox_factory)
    ctx.registry_url = {**REAL_REGISTRIES, "maven": "https://repo1.maven.org/maven2", "cargo": "https://crates.io", "composer": "https://repo.packagist.org",
                        "bundler": "https://rubygems.org", "nuget": "https://api.nuget.org"}
    out = []
    for c in cases:
        if only and not any(x in c["path"] for x in only.split(",")): continue
        t0 = time.time(); src = Path(testbed) / c["path"]
        try:
            ev = run(src, ctx, Strategy("resolver_agent", True))
        except Exception as e:     # driver must never die on one case
            ev = {"outcome": "failed", "error": f"driver: {type(e).__name__}: {e}", "plan": [], "gates": []}
        r = {"case": c["path"].replace("fixtures/", ""), "ecosystem": c["ecosystem"], "package": c["package"], "pinned": c["pinned_version"],
             **judge(c, ev), "seconds": round(time.time() - t0, 1), "evidence": ev}
        out.append(r); on_case(r)
    return out


def markdown_table(rows) -> str:
    L = ["| case | expected | platform | outcome | fixed ver (exp / chosen) | ver | gates (non-pass) | note |", "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        ev = r["evidence"]; bad = ",".join(f"{g['name']}:{g['status']}" for g in ev.get("gates", []) if g["status"] != "pass") or "-"
        note = (ev.get("error") or ev.get("reason") or "")[:60]
        L.append(f"| {r['case']} | {r['expected']} | {r['got']} | {'MATCH' if r['outcome_match'] else '**MISMATCH**'} | {r['expected_version'] or '-'} / {r['chosen'] or '-'} | "
                 f"{'' if r['version_match'] is None else ('ok' if r['version_match'] else 'DIFF')} | {bad} | {note} |")
    return "\n".join(L)


def open_prs(rows, testbed: Path, adapter: GitHubAdapter, *, max_prs: int, log=print) -> list[dict]:
    """PRs only for outcome == verified. Files are written under the case's directory in the target repo."""
    repo = ALLOWED_REPO
    local_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=testbed, capture_output=True, text=True).stdout.strip()
    base, sha = adapter.default_branch_sha(repo)
    if not adapter.guard.dry_run and sha != local_head: raise RuntimeError(f"local clone HEAD {local_head[:8]} != remote {base} {sha[:8]}: refusing to push stale content")
    prs = []
    for r in rows:
        ev = r["evidence"]
        if len(prs) >= max_prs: break
        if ev.get("outcome") != "verified": continue
        if r.get("version_match") is False:
            log(f"skip PR {r['case']}: the case's own package was not the one fixed (deferred or different version)"); continue
        job = uuid.uuid4().hex[:8]; branch = f"remediation/{job}-{slug(r['case'])}"; prefix = "fixtures/" + r["case"] + "/"
        files = {prefix + k: v for k, v in ev["changed_files"].items()}
        body = render_markdown(ev, job) + ("\n\n> Run context: deterministic resolver + MOCK LLM (no model credential available); operator-authorized live run via the guarded adapter. "
                                           "Not merged by the platform.\n")
        v = ev["versions"]; title = f"[remediation] {r['case']}: " + ", ".join(f"{k} {x['from']} -> {x['to']}" for k, x in v.items())
        try:
            adapter.push_branch(repo, branch, files, sha, f"Remediate {r['case']} (job {job})")
            pr = adapter.open_pull_request(repo, branch, base, title, body)
        except GuardViolation as e:
            log(f"STOP: {e}"); break
        prs.append({"case": r["case"], "branch": branch, "url": pr.url, "number": pr.number, "created": pr.created, "files": sorted(files)}); log(f"PR {r['case']}: {pr.url}")
    return prs
