"""Application service used by API, worker and MCP. All state in Postgres; every write is audited."""
from __future__ import annotations
import json, logging, shutil, subprocess, tempfile, uuid
from pathlib import Path
from sqlalchemy import text
from . import ecosystems, evidence, resolver as R
from .pipeline import Ctx, Strategy, run as run_pipeline, IGNORE
from . import obs
from .metering import is_prod
from .metering.entitlements import Decision, Denied, quota_decision
from .metering.ledger import QuotaExhausted

log = logging.getLogger("remediation.service")


class NotApproved(PermissionError): pass
class NotFound(KeyError): pass


class Service:
    def __init__(self, db, queue, store, registry, registry_url, kb_root, llm, scm, secrets=None, workspace_root=None,
                 ledger=None, entitlements=None):
        self.db, self.q, self.store, self.registry = db, queue, store, registry
        self.registry_url, self.kb_root, self.llm, self.scm = registry_url, kb_root, llm, scm
        self.workspace_root = workspace_root
        self.ledger, self.entitlements = ledger, entitlements     # metering; both None = unmetered (dev/test only)

    # ---- metering (one use = one PR created; see metering/)
    def require(self, account_id, action, tenant):
        """Raise Denied unless the person may do `action` in `tenant`. Without metering this is a no-op; without a
        person (a bearer token with no account claim) prod still refuses writes to a frozen organisation."""
        if self.entitlements is None: return
        if account_id is None:
            if is_prod() and self.entitlements.store.is_frozen(str(tenant)):
                raise Denied(Decision(False, "org_frozen", {"tenant_id": str(tenant)}))
            return
        d = self.entitlements.can(str(account_id), action, tenant_id=str(tenant))
        if not d.allowed:
            if action == "submit_job": obs.QUOTA_REFUSALS.labels(d.code).inc()
            raise Denied.of(d)

    @staticmethod
    def job_account(job) -> str | None:
        a = job.get("account_id") or (job.get("params") or {}).get("account_id")
        return str(a) if a else None

    def release_usage(self, job, reason):
        """Give the job's reserved use back (idempotent; no-op when it was never reserved or already settled)."""
        aid = self.job_account(job)
        if aid and self.ledger: self.ledger.release(aid, str(job["id"]), reason)

    def _settle(self, job, outcome):
        """After a run: verified holds its use for the PR approval, needs_approval keeps it (a re-run supersedes it),
        every other outcome returns it. A ledger error is logged, not raised: the reaper is the backstop."""
        aid = self.job_account(job)
        if not aid or not self.ledger: return
        try:
            if outcome == "verified": self.ledger.mark_awaiting(aid, str(job["id"]))
            elif outcome != "needs_approval": self.ledger.release(aid, str(job["id"]), outcome)
        except Exception as e:
            obs.log(log, logging.ERROR, "usage settlement failed", job=str(job["id"]), outcome=outcome, error=str(e))

    def reap_usage(self, now=None) -> int:
        """Release stale reservations, never one whose job holds a live lease."""
        if not self.ledger: return 0
        return self.ledger.reap(now=now, keep=self.q.live_ids())

    # ---- upstream data sync bookkeeping + staleness
    def record_sync_run(self, source, status, stats, error):
        import json as _j
        with self.db.system() as c:
            c.execute(text("INSERT INTO sync_runs(source,status,stats,error) VALUES (:s,:st,CAST(:x AS jsonb),:e)"),
                      {"s": source, "st": status, "x": _j.dumps(stats, default=str), "e": error})
        self.db.audit(None, "sync", f"sync.{status}", source, {"stats": stats, "error": error})

    def db_last_sync(self):
        with self.db.system() as c:
            return c.execute(text("SELECT max(finished_at) FROM sync_runs")).scalar()

    def data_status(self, max_hours: float = 48.0) -> dict:
        """Per-source freshness. Stale/failed sync NEVER blocks serving: last good data stays in use, and this reports it."""
        from .sync.state import staleness
        with self.db.system() as c:
            rows = c.execute(text("SELECT source, max(finished_at) FILTER (WHERE status='ok'), max(finished_at) FILTER (WHERE status='failed') FROM sync_runs GROUP BY source")).all()
        src = {r[0]: {**staleness(r[1].isoformat() if r[1] else None, max_hours), "last_failure": r[2].isoformat() if r[2] else None} for r in rows}
        return {"configured": bool(src), "stale": (not src) or any(v["stale"] for v in src.values()), "sources": src, "max_age_hours": max_hours}

    # ---- repo materialisation (orchestrator side; credentials never enter the sandbox)
    def checkout(self, project: dict, dest: Path, token_provider=None) -> Path:
        if project.get("local_path"):
            shutil.copytree(project["local_path"], dest, ignore=IGNORE); return dest
        argv = ["git"]
        if token_provider:   # header only exists in this subprocess's argv, not in the repo config or the sandbox
            import base64
            argv += ["-c", "http.extraheader=Authorization: Basic " + base64.b64encode(f"x-access-token:{token_provider()}".encode()).decode()]
        argv += ["clone", "--depth", "1", self.scm.clone_url(project["repo"]), str(dest)]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        if r.returncode: raise RuntimeError("clone failed: " + r.stderr[-200:].replace(argv[2] if len(argv) > 2 else "", "[redacted]"))
        shutil.rmtree(dest / ".git", ignore_errors=True); return dest

    def _project(self, tenant, project_id):
        with self.db.tenant(tenant) as c:
            r = c.execute(text("SELECT * FROM projects WHERE id=:i"), {"i": project_id}).first()
        if not r: raise NotFound(project_id)
        return dict(r._mapping)

    # ---- find_affected (driver scan from declarations; no install, no sandbox)
    def find_affected(self, tenant, project_id) -> list[dict]:
        proj = self._project(tenant, project_id)
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = self.checkout(proj, Path(t) / "r")
            eco = ecosystems.detect(repo)
            if not eco: return []
            out = []
            for d in eco.declared_deps(repo):
                for m in self.store.lookup(d.ecosystem, d.name, d.version):
                    out.append({"package": d.name, "version": d.version, "direct": d.direct, "advisory": m.advisory.id,
                                "summary": m.advisory.summary, "fix_state": m.fix_state.value, "fixed_versions": m.fixed_versions,
                                **self.store.enrich(m), "source": m.advisory.source, "license": m.advisory.license})
        with self.db.tenant(tenant) as c:
            for f in out:
                c.execute(text("INSERT INTO findings(tenant_id,project_id,package,version,advisory,fix_state,fixed_versions,kev,epss,summary) "
                               "VALUES (:t,:p,:pk,:v,:a,:fs,CAST(:fv AS jsonb),:k,:e,:s) ON CONFLICT (project_id,package,version,advisory) DO UPDATE SET kev=EXCLUDED.kev, epss=EXCLUDED.epss"),
                          {"t": str(tenant), "p": project_id, "pk": f["package"], "v": f["version"], "a": f["advisory"], "fs": f["fix_state"],
                           "fv": json.dumps(f["fixed_versions"]), "k": f["kev"], "e": f["epss"], "s": f["summary"]})
        return out

    def propose_version(self, tenant, project_id, package) -> dict:
        proj = self._project(tenant, project_id); params = proj.get("params") or {}
        pol = R.Policy(**{k: v for k, v in params.get("policy", {}).items() if k in R.Policy.__dataclass_fields__})
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = self.checkout(proj, Path(t) / "r"); eco = ecosystems.detect(repo)
            d = next((x for x in eco.declared_deps(repo) if x.name == package.lower()), None) if eco else None
            if not d: raise NotFound(package)
            return R.resolve(self.store, eco.osv_name, d.name, d.version, self.registry.versions(eco.osv_name, d.name), pol).to_dict()

    # ---- jobs
    def submit(self, tenant, project_id, actor, idempotency_key, strategy="resolver_agent", use_pack=True, approved_majors=(),
               account_id=None):
        """Enqueue a remediation job drawing on `account_id`'s allowance: entitlement check, then reserve a use against
        a fresh job id, then enqueue under that id (released again if the enqueue fails or the key already exists).
        Without a person, only the dev/testbed/test profiles run the job unmetered."""
        params = {"strategy": strategy, "use_pack": use_pack, "approved_majors": list(approved_majors)}
        if account_id is None:
            if is_prod(): raise PermissionError("account required")
            jid, created = self.q.enqueue(tenant, project_id, idempotency_key, params)
        elif self.ledger is None:
            if is_prod(): raise RuntimeError("metering is not configured")
            params["account_id"] = str(account_id)
            jid, created = self.q.enqueue(tenant, project_id, idempotency_key, params, account_id=account_id)
        else:
            account_id = str(account_id); params["account_id"] = account_id
            existing = self.q.find(tenant, idempotency_key)
            if existing: return existing, False          # idempotent retry: no second reservation
            self.require(account_id, "submit_job", tenant)
            new_id = str(uuid.uuid4())
            try: self.ledger.reserve(account_id, new_id)
            except QuotaExhausted as e:                    # lost a race with another submit since the check
                self.require(account_id, "submit_job", tenant)     # the plan-specific refusal, when it now applies
                obs.QUOTA_REFUSALS.labels("quota_exhausted").inc()
                raise Denied.of(quota_decision(e.resets_at))
            try: jid, created = self.q.enqueue(tenant, project_id, idempotency_key, params, job_id=new_id, account_id=account_id)
            except Exception:
                self.ledger.release(account_id, new_id, "enqueue_failed"); raise
            if not created: self.ledger.release(account_id, new_id, "duplicate")
        if created: self.db.audit(tenant, actor, "job.submit", jid, params)
        return jid, created

    def execute_job(self, job: dict) -> dict:
        """Run the pipeline for a claimed job and persist results. Called by the worker."""
        tenant, jid = str(job["tenant_id"]), str(job["id"])
        proj = self._project(tenant, str(job["project_id"])); p = job["params"] or {}
        pol = R.Policy(**{k: v for k, v in (proj.get("params") or {}).get("policy", {}).items() if k in R.Policy.__dataclass_fields__})
        ctx = Ctx(self.store, self.registry, self.registry_url, self.kb_root, self.llm, pol, self.workspace_root,
                  set(p.get("approved_majors", [])), on_event=lambda s, m, **k: self.q.event(tenant, jid, s, m))
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = self.checkout(proj, Path(t) / "r")
            ev = run_pipeline(repo, ctx, Strategy(p.get("strategy", "resolver_agent"), p.get("use_pack", True)))
        for g in ev.get("gates", []): obs.GATES.labels(g["name"], g["status"]).inc()
        obs.JOBS.labels(ev["outcome"]).inc()
        kind = {"needs_approval": "major_bump", "verified": "open_pr"}.get(ev["outcome"])
        if kind:
            with self.db.tenant(tenant) as c:
                c.execute(text("INSERT INTO approvals(tenant_id,job_id,kind,requested_by) VALUES (:t,:j,:k,'pipeline') ON CONFLICT (job_id,kind) DO NOTHING"),
                          {"t": tenant, "j": jid, "k": kind})
        self._settle(job, ev["outcome"])
        return ev

    # ---- approvals (human gate)
    def decide(self, tenant, job_id, kind, approve: bool, actor, note=""):
        with self.db.tenant(tenant) as c:
            n = c.execute(text("UPDATE approvals SET status=:s, decided_by=:a, decided_at=now(), note=:n WHERE job_id=:j AND kind=:k AND status='pending'"),
                          {"s": "approved" if approve else "rejected", "a": actor, "n": note, "j": job_id, "k": kind}).rowcount
        if not n: raise NotFound("no pending approval")
        self.db.audit(tenant, actor, f"approval.{'approved' if approve else 'rejected'}", job_id, {"kind": kind, "note": note})
        if not approve:
            job = self.q.get(tenant, job_id)
            if job: self.release_usage(job, f"rejected_{kind}")
        elif kind == "major_bump":
            # the approved re-run is the same logical use: hand the held use back, then the re-run reserves its own
            job = self.q.get(tenant, job_id)
            self.release_usage(job, "superseded")
            pkgs = (job["result"] or {}).get("needs_approval_for", [])
            return self.submit(tenant, str(job["project_id"]), actor, f"{job_id}:approved-majors", (job["params"] or {}).get("strategy", "resolver_agent"),
                               (job["params"] or {}).get("use_pack", True), pkgs, account_id=self.job_account(job))
        return None

    def approvals(self, tenant, status="pending"):
        with self.db.tenant(tenant) as c:
            return [dict(r._mapping) for r in c.execute(text("SELECT * FROM approvals WHERE status=:s ORDER BY created_at DESC"), {"s": status})]

    # ---- open_pr: only the orchestrator pushes, only the reviewed diff, only after approval
    def open_pr(self, tenant, job_id, actor, account_id=None):
        self.require(account_id, "open_pr", tenant)
        job = self.q.get(tenant, job_id)
        if not job or job["status"] != "done": raise NotFound(job_id)
        ev = job["result"] or {}
        if ev.get("outcome") != "verified": raise NotApproved(f"job outcome is {ev.get('outcome')}; only verified fixes can open a PR")
        with self.db.tenant(tenant) as c:
            st = c.execute(text("SELECT status FROM approvals WHERE job_id=:j AND kind='open_pr'"), {"j": job_id}).scalar()
        if st != "approved": raise NotApproved("open_pr requires an approved human decision")
        proj = self._project(tenant, str(job["project_id"]))
        base, sha = self.scm.default_branch_sha(proj["repo"])
        import re as _re
        slug = _re.sub(r"[^a-z0-9._-]+", "-", proj["name"].lower()).strip("-.")[:50] or "fix"
        branch = f"remediation/{job_id[:8]}-{slug}"
        self.scm.push_branch(proj["repo"], branch, ev["changed_files"], sha, f"Remediate vulnerable dependencies (job {job_id[:8]})")
        bundle = evidence.bundle(ev, job_id)
        pr = self.scm.open_pull_request(proj["repo"], branch, base, f"[remediation] fix {', '.join(ev['versions'])}", bundle["markdown"])
        self.db.audit(tenant, actor, "pr.open", job_id, {"url": pr.url, "created": pr.created})
        self._consume(job)
        return pr

    def _consume(self, job):
        """The PR exists: count the use (idempotent; a second open_pr counts nothing). A released reservation is
        logged and counted by the ledger (usage_lost_consume_total); a failure here never hides the PR."""
        aid = self.job_account(job)
        if not aid or not self.ledger: return
        try: self.ledger.consume(aid, str(job["id"]))
        except Exception as e:
            obs.USAGE_LOST_CONSUME.inc()
            obs.log(log, logging.WARNING, "usage consume failed after PR", job=str(job["id"]), error=str(e))
