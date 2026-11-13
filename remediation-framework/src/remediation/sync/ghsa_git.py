"""Unauthenticated path: the public github/advisory-database git repo (OSV-format JSON, CC-BY-4.0), reviewed advisories only.
Works with no token. Incremental by each record's `modified` field against the stored mark; HEAD sha recorded."""
from __future__ import annotations
import json, subprocess
from pathlib import Path
from . import licenses, shards

REPO = "https://github.com/github/advisory-database.git"


def _git(args, cwd=None):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=1800)
    if r.returncode: raise RuntimeError(f"git {args[0]} failed: {r.stderr[-300:]}")
    return r.stdout.strip()


def sync(data_dir, state, cache_dir, repo_url: str = REPO, sink=None) -> dict:
    cache = Path(cache_dir) / "advisory-database"
    if (cache / ".git").exists():
        _git(["fetch", "--depth", "1", "origin"], cache); _git(["reset", "--hard", "FETCH_HEAD"], cache)
    else:
        cache.parent.mkdir(parents=True, exist_ok=True)
        _git(["clone", "--depth", "1", repo_url, str(cache)])
    head = _git(["rev-parse", "HEAD"], cache)
    since = state.get("ghsa-git", "hwm")
    stats = {"mode": "incremental" if since else "full", "scanned": 0, "admitted": 0, "head": head}
    by_eco: dict[str, tuple[list, set]] = {}; newest = since or ""
    whole: list[dict] = []; gone: set[str] = set()   # whole records for the sink (see ghsa_graphql.sync)
    for p in (cache / "advisories" / "github-reviewed").rglob("GHSA-*.json"):
        stats["scanned"] += 1
        r = json.loads(p.read_text()); mod = r.get("modified", "")
        if since and mod <= since: continue
        newest = max(newest, mod)
        if not licenses.admit(r["id"]): continue
        r["_sync"] = {"source": "ghsa-git", "license": "CC-BY-4.0", "attribution": licenses.ADMIT["GHSA"][1]}
        (gone.add(r["id"]) if r.get("withdrawn") else whole.append(r))
        ecos = {a.get("package", {}).get("ecosystem") for a in r.get("affected", [])}
        for e in ecos:
            if not e: continue
            if r.get("withdrawn"): by_eco.setdefault(e, ([], set()))[1].add(r["id"])
            else: by_eco.setdefault(e, ([], set()))[0].append({**r, "affected": [a for a in r["affected"] if a.get("package", {}).get("ecosystem") == e]})
        if not r.get("withdrawn"): stats["admitted"] += 1
    for eco, (ups, rem) in by_eco.items(): shards.merge(data_dir, "ghsa-git", eco, ups, rem)
    if sink and (whole or gone): stats["items"] = sink("ghsa-git", whole, gone, bulk=not since)
    if newest and newest != since: state.set("ghsa-git", "hwm", newest)
    state.set("ghsa-git", "head", head)
    return stats
