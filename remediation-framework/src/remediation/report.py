"""A remediation report in Markdown, built from a finished scan: what is vulnerable, in which folder, what to update it
to, and the command to do it. No code is touched and no fix job runs, so it costs no fix allowance. Untrusted text
(advisory summaries) is escaped so it cannot break the tables."""
from __future__ import annotations

import datetime as dt
import re

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
# the command that moves one package to a version, by the ecosystem name the scanner reports
COMMANDS = {
    "pip": 'pip install "{p}=={v}"  # and set {p}=={v} in your requirements file',
    "poetry": "poetry add {p}@{v}",
    "npm": "npm install {p}@{v}",
    "yarn": "yarn upgrade {p}@{v}",
    "meteor": "meteor npm install {p}@{v}",
}


def _esc(text, n: int = 140) -> str:
    t = re.sub(r"\s+", " ", str(text or "")).strip()[:n]
    return t.replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")


def _vkey(v: str):
    """Last-resort ordering for versions neither PEP 440 nor semver can read: numeric parts as numbers, the rest as text."""
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.\-+]", str(v)) if p]


def highest(versions) -> str | None:
    """The largest of several fixed versions (what clears every advisory for one package)."""
    vs = [str(v) for v in versions if v]
    if not vs: return None
    try:
        from packaging.version import Version
        return max(vs, key=Version)
    except Exception:
        pass
    try:
        from .versions import SemVer
        return max(vs, key=SemVer)
    except Exception:
        return sorted(vs, key=_vkey)[-1]


def build(project_name: str, repo: str, scan: dict, findings: list[dict], now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(dt.timezone.utc)
    index: dict[str, dict] = {f"{f['package']}|{f['version']}|{f['advisory']}": f for f in findings}
    locs = scan.get("locations") or []
    L = [f"# Vulnerability remediation report: {_esc(project_name, 100)}", "",
         f"Repository: `{_esc(repo, 120)}`  ", f"Scanned: {now:%Y-%m-%d %H:%M} UTC  ",
         f"Locations checked: {len(locs)} · pinned dependencies: {scan.get('dependencies', 0)} · findings: {scan.get('count', 0)}"
         + (f" · skipped (unreadable version): {scan['skipped']}" if scan.get("skipped") else ""), ""]
    kev = [f for f in index.values() if f.get("kev")]
    sev: dict[str, int] = {}
    for f in index.values(): sev[str(f.get("severity") or "UNKNOWN").upper()] = sev.get(str(f.get("severity") or "UNKNOWN").upper(), 0) + 1
    if index:
        L += ["## Summary", "", "| Severity | Findings |", "|---|---|"]
        L += [f"| {k.title()} | {sev[k]} |" for k in sorted(sev, key=lambda k: SEV_ORDER.get(k, 9))]
        L += ["", f"**{len(kev)}** of these are in CISA's Known Exploited Vulnerabilities list: update them first." if kev else
              "None are in CISA's Known Exploited Vulnerabilities list.", ""]
    shown = 0
    for loc in locs:
        keys = loc.get("keys") or []
        rows: dict[tuple, list[dict]] = {}
        for k in keys:
            f = index.get(k)
            if f: rows.setdefault((f["package"], f["version"]), []).append(f)
        if not rows and not loc.get("findings"): continue
        shown += 1
        where = "repository root" if loc.get("path") in (".", "", None) else loc["path"]
        L += [f"## {_esc(where, 100)}", "", f"Ecosystem: {_esc(loc.get('ecosystem'), 30)} · {loc.get('dependencies', 0)} pinned dependencies", ""]
        if not rows:
            L += ["_Findings were found here but their details are not available in this report; re-run the scan._", ""]
            continue
        L += ["| Package | Current | Update to | Worst severity | Known exploited | Advisories |", "|---|---|---|---|---|---|"]
        ordered = sorted(rows.items(), key=lambda kv: (min(SEV_ORDER.get(str(f.get("severity") or "UNKNOWN").upper(), 9) for f in kv[1]),
                                                        kv[0][0]))
        cmds = []
        for (pkg, ver), fs in ordered:
            fixed = highest(v for f in fs for v in (f.get("fixed_versions") or []))
            worst = min((str(f.get("severity") or "UNKNOWN").upper() for f in fs), key=lambda s: SEV_ORDER.get(s, 9))
            ids = ", ".join(sorted({f["advisory"] for f in fs})[:6]) + (" …" if len(fs) > 6 else "")
            L.append(f"| `{_esc(pkg, 60)}` | {_esc(ver, 30)} | {('**' + _esc(fixed, 30) + '**') if fixed else 'no fix known'} | {worst.title()} | "
                     f"{'yes' if any(f.get('kev') for f in fs) else ''} | {_esc(ids, 200)} |")
            tmpl = COMMANDS.get(str(loc.get("ecosystem")))
            if fixed and tmpl: cmds.append(tmpl.format(p=_esc(pkg, 60), v=_esc(fixed, 30)))
        L.append("")
        if cmds:
            L += ["Update commands (run in this folder):", "", "```sh", *cmds[:60], "```", ""]
        elif any((f.get("fixed_versions") for fs in rows.values() for f in fs)):
            L += ["Update each package to the version shown, using your package manager.", ""]
        top = [f for fs in rows.values() for f in fs if f.get("summary")]
        top.sort(key=lambda f: (not f.get("kev"), SEV_ORDER.get(str(f.get("severity") or "UNKNOWN").upper(), 9)))
        if top:
            L += ["Most urgent:", ""] + [f"- `{_esc(f['package'], 50)}` {_esc(f['advisory'], 40)}: {_esc(f['summary'], 160)}" for f in top[:5]] + [""]
    if not shown:
        L += ["No vulnerable dependencies were found in the files Arachne could read.", ""]
    L += ["---", "", "How to use this report: update the packages above (the commands assume the lockfile is regenerated by your package "
          "manager), run your tests, then re-scan. Generated by Arachne. This report did not change any code.", ""]
    return "\n".join(L)
