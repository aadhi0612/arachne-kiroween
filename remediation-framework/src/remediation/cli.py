"""`python -m remediation sync --source osv|ghsa|kev|epss|all`  (secrets only from the secret store)."""
from __future__ import annotations
import argparse, json, os, sys
from pathlib import Path
from .sync.runner import run_sync, DEFAULT_ECOSYSTEMS
from .secrets import provider_from_env


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="remediation")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="refresh vulnerability data from upstream")
    s.add_argument("--source", default="all", help="osv|ghsa|kev|epss|all (comma separated)")
    s.add_argument("--ecosystems", default=",".join(DEFAULT_ECOSYSTEMS))
    s.add_argument("--ghsa-mode", choices=["auto", "graphql", "git"], default="auto", help="auto = GraphQL if github_token exists in the secret store, else public git repo")
    s.add_argument("--data-dir", default=os.environ.get("SYNC_DATA_DIR", ".work/sync"))
    s.add_argument("--kb", default=str(Path(__file__).resolve().parents[3] / "enterprise-security-kb"))
    s.add_argument("--report", help="write JSON report here")
    a = ap.parse_args(argv)
    try: secrets = provider_from_env()
    except Exception: secrets = None
    record = None
    if os.environ.get("RECORD_SYNC_IN_DB") == "1":
        from .bootstrap import build_service
        svc, _ = build_service(); record = svc.record_sync_run
    rep = run_sync([x for x in a.source.split(",")], data_dir=a.data_dir, kb=a.kb, secrets=secrets,
                   ecosystems=a.ecosystems.split(","), ghsa_mode=a.ghsa_mode, record=record)
    out = json.dumps(rep, indent=1, default=str)
    if a.report: Path(a.report).write_text(out)
    print(out)
    return 0 if rep["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
