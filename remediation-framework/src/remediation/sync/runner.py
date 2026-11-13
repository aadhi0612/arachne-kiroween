"""Orchestrates sync sources. Each source is isolated: a failure keeps last-good data, is recorded, and does not stop the others."""
from __future__ import annotations
import datetime as dt, logging, traceback
from pathlib import Path
from . import osv_bulk, ghsa_graphql, ghsa_git, feeds
from .http import make_client
from .state import SyncState
from ..secrets import SecretNotFound

log = logging.getLogger("remediation.sync")
DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Maven", "Go", "crates.io", "Packagist", "RubyGems", "NuGet"]
SOURCES = ("osv", "ghsa", "kev", "epss")


def run_sync(sources, *, data_dir, kb, secrets=None, http=None, ecosystems=None, ghsa_mode="auto", record=None,
             osv_base=osv_bulk.BASE, graphql_url=ghsa_graphql.URL, ghsa_repo=ghsa_git.REPO, kev_url=feeds.KEV_URL, epss_url=feeds.EPSS_URL,
             epss_filter=True, now=None, state=None, sink=None) -> dict:
    """`state` (default: data_dir/state.json) may be the table-backed ItemSyncState; `sink` (optional AdvisorySink)
    also writes every admitted OSV/GHSA record to the advisories table before that source's mark advances."""
    sources = list(SOURCES) if "all" in sources else list(sources)
    data_dir, kb = Path(data_dir), Path(kb)
    http = http or make_client()
    state = state if state is not None else SyncState(data_dir / "state.json")
    report = {"started": (now or dt.datetime.now(dt.timezone.utc)).isoformat(), "sources": {}}

    def attempt(name, fn):
        try:
            stats = fn(); status, err = "ok", None
            state.mark_ok(name, now)
        except Exception as e:      # keep last good data; record and move on
            log.warning("sync source %s failed: %s", name, e)
            stats, status, err = {}, "failed", f"{type(e).__name__}: {e}"
            report.setdefault("traces", {})[name] = traceback.format_exc()[-600:]
        report["sources"][name] = {"status": status, "stats": stats, "error": err}
        if record: record(name, status, stats, err)

    if "osv" in sources:
        for eco in (ecosystems or DEFAULT_ECOSYSTEMS):
            attempt(f"osv:{eco}", lambda eco=eco: osv_bulk.sync_ecosystem(http, eco, data_dir, state, base=osv_base,
                                                                              sink=sink))
    if "ghsa" in sources:
        def ghsa():
            mode = ghsa_mode
            if mode == "auto":
                try: secrets.get("github_token"); mode = "graphql"
                except (SecretNotFound, AttributeError): mode = "git"     # no token: the public git repo path
            if mode == "graphql":
                return {"path": "graphql", **ghsa_graphql.sync(ghsa_graphql.GhsaGraphQL(lambda: secrets.get("github_token"), http, graphql_url), data_dir, state, sink)}
            return {"path": "git", **ghsa_git.sync(data_dir, state, data_dir / "cache", ghsa_repo, sink)}
        attempt("ghsa", ghsa)
    if "kev" in sources:
        attempt("kev", lambda: feeds.sync_kev(http, state, kb / "vulndb" / "kev.csv", kev_url))
    if "epss" in sources:
        def epss():
            only = None
            if epss_filter:
                from ..vulndb.store import VulnStore
                st = VulnStore.load(kb, synced_dir=data_dir)
                only = {x for a in st.all_advisories() for x in [a.id, *a.aliases] if x.startswith("CVE-")}
            return feeds.sync_epss(http, state, kb / "vulndb" / "epss.csv", epss_url, only)
        attempt("epss", epss)
    report["ok"] = all(s["status"] == "ok" for s in report["sources"].values())
    return report
