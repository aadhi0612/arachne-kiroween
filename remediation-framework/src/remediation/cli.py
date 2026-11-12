"""`python -m remediation sync --source osv|ghsa|kev|epss|all`  (secrets only from the secret store).
`python -m remediation reap-usage` releases stale usage reservations once and prints how many.
`python -m remediation seed-plans --env <env>` writes the plan catalog to that environment's DynamoDB billing table
(idempotent: prints how many plans it wrote, 0 when they were already current)."""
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
    t = sub.add_parser("testbed", help="run against the external test-target repo and compare with EXPECTED.json")
    t.add_argument("--repo", required=True, help="local clone of aadhi0612/vulnerabilities")
    t.add_argument("--expected"); t.add_argument("--only"); t.add_argument("--approve-majors", action="store_true"); t.add_argument("--partial", action="store_true", help="fix what needs no approval and defer majors (labelled PARTIAL)")
    t.add_argument("--live", action="store_true", help="REQUIRED for any GitHub write; default is dry-run (nothing is sent, token never read)")
    t.add_argument("--max-prs", type=int, default=10); t.add_argument("--pr-cases", help="comma separated substrings: only these verified cases get PRs")
    t.add_argument("--sandbox", choices=["local", "docker"], default="local", help="docker = per-ecosystem toolchain image on the egress-limited network (scripts/sandbox_net.sh up)")
    t.add_argument("--report-dir", default=".work/testbed")
    t.add_argument("--kb", default=str(Path(__file__).resolve().parents[3] / "enterprise-security-kb"))
    sub.add_parser("reap-usage", help="release stale usage reservations once (jobs with a live lease are kept)")
    sp = sub.add_parser("seed-plans", help="write the plan catalog to an environment's DynamoDB tables (idempotent)")
    sp.add_argument("--env", required=True, help="environment name: tables arachne-<env>-*")
    sp.add_argument("--region", default=os.environ.get("AWS_REGION"))
    sp.add_argument("--endpoint-url", help="DynamoDB endpoint (DynamoDB Local); default: AWS")
    a = ap.parse_args(argv)
    if a.cmd == "testbed": return _testbed(a)
    if a.cmd == "reap-usage": return _reap_usage()
    if a.cmd == "seed-plans": return _seed_plans(a)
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


def _reap_usage() -> int:
    from . import bootstrap
    svc, _ = bootstrap.build_service()
    if svc.ledger is None:
        print("metering is not configured", file=sys.stderr); return 2
    print(svc.reap_usage())
    return 0


def _seed_plans(a) -> int:
    """seed_plans under SystemScope("seed"); no identity salt is involved, so the repository is bound directly."""
    from datetime import datetime, timezone
    from .store.factory import open_dynamo_items
    from .store.item.billing import PLANS, ItemPlanRepo
    from .store.scopes import SystemScope
    items = open_dynamo_items(a.env, region=a.region, endpoint_url=a.endpoint_url)
    repo = ItemPlanRepo(items, SystemScope("seed"), lambda: datetime.now(timezone.utc))
    print(repo.seed_plans(PLANS))
    return 0


def _testbed(a) -> int:
    from . import testbed as T
    from .scm.github import GitHubAdapter
    from .scm.guard import GitHubGuard
    repo = Path(a.repo); exp = Path(a.expected or repo / "fixtures/EXPECTED.json"); out = Path(a.report_dir); out.mkdir(parents=True, exist_ok=True)
    rows = T.run_cases(repo, exp, Path(a.kb), only=a.only, approve_majors=a.approve_majors, partial=a.partial, sandbox_factory=_docker_factory() if a.sandbox == 'docker' else None, on_case=lambda r: print(f"{r['case']:38} expected={r['expected']:17} got={r['got']:17} {'OK' if r['outcome_match'] else 'MISMATCH'}", flush=True))
    (out / "results.json").write_text(json.dumps(rows, indent=1, default=str)); (out / "table.md").write_text(T.markdown_table(rows))
    secrets = provider_from_env() if a.live else None
    guard = GitHubGuard(T.ALLOWED_REPO, dry_run=not a.live)
    adapter = GitHubAdapter(lambda: secrets.get("github_token"), guard)
    sel = [r for r in rows if not a.pr_cases or any(x in r["case"] for x in a.pr_cases.split(","))]
    prs = T.open_prs(sel, repo, adapter, max_prs=min(a.max_prs, 10))
    (out / "prs.json").write_text(json.dumps({"live": a.live, "prs": prs, "writes_used": guard.writes, "planned": guard.planned if not a.live else []}, indent=1))
    print(f"live={a.live} PRs={len(prs)} writes_used={guard.writes}/20")
    return 0


DOCKER_IMAGES = {"maven": "maven", "cargo": "rust", "composer": "php", "bundler": "ruby", "nuget": "dotnet", "meteor": "meteor"}


def _docker_factory():
    from .sandbox import DockerSandbox, LocalProcessSandbox
    def f(home, eco):
        img = DOCKER_IMAGES.get(eco)
        if img == "meteor":     # Meteor's warehouse (sqlite metadata) must be writable: a named volume seeded from the image (scripts/meteor_volume.sh)
            return DockerSandbox("remediation-toolchain-meteor:local", proxy_url="http://egress-proxy:3128", mirror_env={"METEOR_WAREHOUSE_DIR": "/opt/meteor"},
                                 volumes=["remediation-meteor-warehouse:/opt/meteor"])
        return DockerSandbox(f"remediation-toolchain-{img}:local", proxy_url="http://egress-proxy:3128") if img else LocalProcessSandbox(home)
    return f
