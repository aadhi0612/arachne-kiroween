"""PR-writer agent (deterministic template) + evidence bundle rendering."""
from __future__ import annotations

ICON = {"pass": "PASS", "fail": "FAIL", "unverifiable": "UNVERIFIABLE", "needs_approval": "NEEDS APPROVAL", "error": "ERROR", "skipped": "SKIPPED"}


def render_markdown(ev: dict, job_id: str = "") -> str:
    L = [f"## Automated dependency remediation (job `{job_id}`)", "",
         f"**Outcome:** `{ev['outcome']}`  |  **Confidence:** {ev.get('confidence')}", "",
         "### Plan", ""]
    for p in ev.get("plan", []):
        L.append(f"- `{p['package']}` {p['current']} -> `{p.get('chosen')}` ({p['status']}{', MAJOR bump' if p.get('major_bump') else ''}); "
                 f"advisories: {', '.join(p.get('advisories', [])) or 'none'}"
                 + (f"; {p['reason']}" if str(p.get("reason", "")).startswith("companion pin") else ""))
        for r in p.get("rejected", []): L.append(f"  - rejected `{r['version']}`: {r['why']}")
    if ev.get("deferred_majors"): L += ["", f"**PARTIAL fix.** Deferred (major bump, needs human approval): {', '.join(ev['deferred_majors'])}"]
    L += ["", "### Gate results", "", "| Gate | Result | Note |", "|---|---|---|"]
    for g in ev.get("gates", []): L.append(f"| {g['name']} | {ICON.get(g['status'], g['status'])} | {g.get('summary', '')} |")
    td = next((g for g in ev.get("gates", []) if g["name"] == "test_delta"), None)
    if td:
        d = td["detail"]; L += ["", "### Test delta", ""]
        if "lost" in d: L += [f"- baseline: {d['baseline']}", f"- after: {d['after']}", f"- lost: {d['lost']}"]
        else: L += [f"- {td['status']}: {d.get('reason', td.get('summary', ''))}"]
    gt = ev.get("generated_tests") or []
    if gt or ev.get("generated_tests_note"):
        L += ["", "### Generated tests", "",
              "_Deterministic smoke tests (installed version, importability, names this project uses). Not behavioural coverage._", ""]
        for t in gt:
            L.append(f"- `{t['path']}` ({t['runner']}): {str(t.get('state', 'passed' if t.get('passed') else 'failed')).upper()}"
                     + (" (not auto-discovered; run `node --test arachne-tests/`)" if t["runner"] == "node:test" else ""))
        if ev.get("generated_tests_note"): L.append(f"- {ev['generated_tests_note']}")
    rs = next((g for g in ev.get("gates", []) if g["name"] == "independent_rescan"), None)
    if rs and rs["status"] != "skipped":
        L += ["", "### Independent rescan", "", f"- inventory source: {rs['detail'].get('path')}",
              f"- target advisories remaining: {rs['detail'].get('target_advisories_remaining')}"]
    if ev.get("agent"):
        L += ["", "### LLM fixer (first-party code; LOW confidence, review the diff)"]
        for a in ev["agent"]["attempts"]:
            L.append(f"- {a['explanation']} (accepted {len(a['accepted'])}, rejected {len(a['rejected'])}, injection signals {a['injection_signals']})")
    L += ["", "### Diff", "", "```diff", ev.get("diff", "").strip(), "```", "",
          "_Opened by Arachne at a person's request. Review before merging. Sandbox had no cloud or git credentials._"]
    return "\n".join(L)


def bundle(ev: dict, job_id: str) -> dict:
    slim = {k: v for k, v in ev.items() if k not in ("changed_files",)}
    return {"job_id": job_id, "evidence": slim, "markdown": render_markdown(ev, job_id)}
