"""Application service used by API, worker and MCP. Every read and write goes through the storage ports
(remediation.store): each method binds the narrowest scope itself, so the same code runs on the Postgres adapter and on
the item backends (memory, DynamoDB). Every write is audited.

Scopes:
  - tenant data (projects, findings, jobs, approvals): `TenantScope(tenant, account_id)` of the caller; a person who
    is not the caller never appears in it.
  - usage settles (mark_awaiting, release, consume, is_overage): SystemScope, acting on the JOB's stored account and
    allowance key (`email_key`, Ruling 23), never the caller's: the worker and a second member who approves or opens
    the PR settle the submitter's use. The job itself was read under the caller's tenant scope first, so a caller can
    only settle a job of its own tenant.
  - reaper, sync bookkeeping, readiness, the shared advisory-explanation cache: SystemScope.
"""
from __future__ import annotations
import logging, re, shutil, subprocess, tempfile, threading, time, uuid
from pathlib import Path
from . import ecosystems, evidence, resolver as R
from .pipeline import Ctx, Strategy, run as run_pipeline, safe_copytree, strip_escaping_symlinks
from . import obs
from .accounts.store import Forbidden
from .metering import is_prod
from .metering.entitlements import QUOTA_CODES, Decision, Denied, quota_decision
from .metering.ledger import QuotaExhausted
from .store.errors import ScopeViolation, Unsupported
from .store.scopes import PersonScope, SystemScope, TenantScope

log = logging.getLogger("remediation.service")
EXPLAIN_MODEL = "template"        # advisory_explain's generator; the shared cache key is `<advisory>#<model>`
APPROVAL_KINDS = ("major_bump", "open_pr")


class NotApproved(PermissionError): pass
class NotFound(KeyError): pass
class PrivateRepoUnsupported(RuntimeError):
    """A connected repository cannot be cloned for a scan or fix job. The API answers 409 `{error: code, detail}`.
    The base class is the ARACHNE_PRIVATE_REPOS-off refusal (scans and fix jobs clone anonymously); the subclasses
    below are the flag-on refusals."""
    code = "private_repo_unsupported"

    def __init__(self, message: str | None = None):
        super().__init__(message or "This repository is private. Private-repository scanning and fixing is not "
                         "enabled on this server; the token you added is used only to open pull requests.")


class PrivateNeedsToken(PrivateRepoUnsupported):
    """ARACHNE_PRIVATE_REPOS on, but the private repository has no stored token (or its provider has no supported
    clone credential)."""
    code = "private_needs_token"


class ScmReauthRequired(PrivateRepoUnsupported):
    """The provider refused to renew the saved sign-in (GitLab/Bitbucket refresh refused, or the token was revoked):
    the person must reconnect. Never retried."""
    code = "scm_reauth"


class CloneCredentialUnavailable(RuntimeError):
    """A transient failure getting the clone credential (provider unreachable during a refresh, secret store error).
    Retried: the scan answers 503, a fix job is requeued."""


class _CloneAuthRefused(RuntimeError):
    """git said the host wants (other) credentials; the message is git's stderr tail with any token redacted."""


_SUBPATH = re.compile(r"[A-Za-z0-9._@+ -]{1,80}(/[A-Za-z0-9._@+ -]{1,80}){0,5}")


def clean_subpath(path) -> str:
    """The folder a fix job works in ('' = repository root): relative, forward slashes, at most 6 segments, no '..', no
    absolute path, no glob or control characters. ValueError otherwise."""
    if path in (None, "", "."): return ""
    if not isinstance(path, str): raise ValueError("path must be text")
    path = path.strip()
    if path.startswith("/"): raise ValueError("path must be a folder inside the repository, like services/api")
    path = path.rstrip("/")
    if path.startswith("./"): path = path[2:]
    if not _SUBPATH.fullmatch(path) or any(seg in ("", ".", "..") or seg.startswith(".git") for seg in path.split("/")):
        raise ValueError("path must be a folder inside the repository, like services/api")
    return path


def relocate_evidence(ev: dict, sub: str) -> dict:
    """The pipeline ran inside `sub`, so every path in its evidence is relative to that folder. Prefix them so the diff,
    the changed files (what a PR pushes) and the lists name the real repository paths."""
    if not sub: return ev
    pre = sub + "/"
    ev["changed_files"] = {pre + k: v for k, v in (ev.get("changed_files") or {}).items()}
    ev["first_party_files_changed"] = [pre + f for f in ev.get("first_party_files_changed") or []]
    for t in ev.get("generated_tests") or []:
        if isinstance(t, dict) and isinstance(t.get("path"), str): t["path"] = pre + t["path"]
    def fix(line: str) -> str:
        for h in ("--- a/", "+++ b/"):
            if line.startswith(h): return h + pre + line[len(h):]
        if line.startswith("diff --git a/"):
            a, _, b = line[len("diff --git a/"):].partition(" b/")
            return f"diff --git a/{pre}{a} b/{pre}{b}"
        return line
    ev["diff"] = "\n".join(fix(l) for l in (ev.get("diff") or "").split("\n"))
    ev["path"] = sub
    return ev


PRIVATE_REPOS_ENV = "ARACHNE_PRIVATE_REPOS"


def private_repos_enabled(env=None) -> bool:
    """Feature flag: '1' turns on private-repository scans and fix jobs (clone with the connection's own token). Default
    off: private repositories are refused exactly as before (public-only)."""
    import os
    return (os.environ if env is None else env).get(PRIVATE_REPOS_ENV, "").strip() == "1"
class PrUnavailable(RuntimeError):
    """A verified fix cannot become a pull request here (no token, Any Git, or the provider refused): download the patch."""
class SandboxRequired(RuntimeError):
    """execute_job was asked to run a fix job in prod without an explicit sandbox (it would fall back to
    LocalProcessSandbox: no egress control, same uid as the orchestrator)."""


def _uuid(v) -> str:
    """Job ids are uuids on every backend: anything else cannot exist (and must not reach SQL as a cast error)."""
    try: return str(uuid.UUID(str(v)))
    except ValueError: raise NotFound(v)


class Service:
    def __init__(self, store, vulns, registry, registry_url, kb_root, llm, scm, secrets=None, workspace_root=None,
                 blobs=None, entitlements=None):
        """`store` is the storage port Store (remediation.store.factory); `vulns` the in-process VulnStore (lookup,
        enrich, feed) the pipeline and MCP read; `entitlements` None = unmetered (dev/test only)."""
        self.storage, self.vulns, self.registry = store, vulns, registry
        self.registry_url, self.kb_root, self.llm, self.scm = registry_url, kb_root, llm, scm
        self.secrets, self.workspace_root, self.blobs = secrets, workspace_root, blobs
        self.entitlements = entitlements
        self.billing = None                                       # BillingService, set by bootstrap
        # (home, ecosystem) -> sandbox for fix jobs. None = pipeline's LocalProcessSandbox, refused in prod: prod jobs
        # run only in the CodeBuild fix-job entrypoint (remediation.codebuild_job), which sets a DockerSandbox factory.
        self.sandbox_factory = None
        self.forbid_local_path = False                            # set by the CodeBuild fix-job entrypoint
        # repository connections (scm/registry.py): network side (DNS check, visibility probe, hardened git) and the
        # write side of the secret store for connection tokens; both injectable for tests
        self.scm_net = None                                       # scm.probe.ScmNet, created on first use
        self.secret_store = None                                  # secrets.SecretWriter; None = token storage off
        self.scm_http = None                                      # httpx.Client for connection adapters (tests)
        # The CloneCredential seam (clone_credentials.py): `.token(tenant, project) -> str | None` for a private
        # connection's clone. None = the default (the per-connection secret, renewing an expiring GitLab/Bitbucket
        # sign-in first). The CodeBuild fix job installs a job-scoped provider (one secret, temporary credentials).
        self.clone_credentials = None
        self.scan_launcher = None                                 # (tenant, project_id) -> None: runs run_scan outside the request
        self.clone_refresh = None                                 # clone_refresh.make_refresher(...): renews an expiring sign-in

    # ---- scopes
    @property
    def metered(self) -> bool:
        return self.entitlements is not None

    @property
    def audit(self):
        """The store's flat audit callable: (tenant_id, actor, action, resource, detail, *, account_id, chain)."""
        return self.storage.audit

    def _tenant(self, tenant, account_id=None):
        return self.storage.bind(TenantScope(str(tenant), None if account_id is None else str(account_id)))

    def _system(self, purpose):
        return self.storage.bind(SystemScope(purpose))

    def _settler(self):
        return self._system("usage-settle").ledger

    # ---- metering (one use = one PR created; see metering/)
    def require(self, account_id, action, tenant):
        """Raise Denied unless the person may do `action` in `tenant`. Without metering this is a no-op; without a
        person (a bearer token with no account claim) prod still refuses writes to a frozen organisation."""
        if self.entitlements is None: return
        if account_id is None:
            if is_prod() and self.entitlements.is_frozen(str(tenant)):
                raise Denied(Decision(False, "org_frozen", {"tenant_id": str(tenant)}))
            return
        d = self.entitlements.can(str(account_id), action, tenant_id=str(tenant))
        if not d.allowed: raise Denied.of(d)

    @staticmethod
    def job_account(job) -> str | None:
        a = job.get("account_id") or (job.get("params") or {}).get("account_id")
        return str(a) if a else None

    def usage(self, account_id) -> dict | None:
        """The person's own usage status (None when unmetered)."""
        if not self.metered or account_id is None: return None
        aid = str(account_id)
        return self.storage.bind(PersonScope(aid)).ledger.status(aid).to_dict()

    def release_usage(self, job, reason):
        """Give the job's reserved use back (idempotent; no-op when it was never reserved or already settled). Uses the
        allowance key stored on the job, so a deleted account's job still settles."""
        aid = self.job_account(job)
        if aid and self.metered:
            self._settler().release(aid, str(job["id"]), reason, email_key=job.get("email_key"))

    def _settle(self, job, outcome):
        """After a run: verified (PR approval) and needs_approval (major-bump approval; the re-run takes the use over)
        wait on a human, so their use is held for the long hold age; every other outcome returns it. A ledger error is
        logged, not raised: the reaper is the backstop."""
        aid = self.job_account(job)
        if not aid or not self.metered: return
        led, jid, ek = self._settler(), str(job["id"]), job.get("email_key")
        try:
            if outcome in ("verified", "needs_approval"): led.mark_awaiting(aid, jid, email_key=ek)
            else: led.release(aid, jid, outcome, email_key=ek)
        except Exception as e:
            obs.log(log, logging.ERROR, "usage settlement failed", job=jid, outcome=outcome, error=str(e))

    def reap_usage(self, now=None, sweep_billing=True) -> int:
        """Release stale reservations, never one whose job is still queued or holds a live lease. `sweep_billing=False`
        leaves the billing sweep to its own scheduled unit (remediation.lambda_worker)."""
        if sweep_billing and self.billing is not None:         # plan reversions after grace / period end
            try: self.billing.sweep()
            except Exception as e: obs.log(log, logging.ERROR, "billing sweep failed", error=str(e))
        if not self.metered: return 0
        sysrepos = self._system("usage-reaper")
        return sysrepos.ledger.reap(now=now, keep=sysrepos.jobs.live_ids())

    # ---- upstream data sync bookkeeping + staleness (system: syncs are global, not tenant data)
    def record_sync_run(self, source, status, stats, error):
        self._system("sync").sync_runs.record(source, status, stats, error)
        self.audit(None, "sync", f"sync.{status}", source, {"stats": stats, "error": error})

    def db_last_sync(self):
        return self._system("sync").sync_runs.last()

    def data_status(self, max_hours: float = 48.0) -> dict:
        """Per-source freshness. Stale/failed sync NEVER blocks serving: last good data stays in use, and this reports it."""
        return self._system("sync").sync_runs.status(max_hours)

    def ping(self) -> bool:
        """Readiness: one cheap read through the store (raises when the backend is unreachable)."""
        self._system("readyz").sync_runs.last()
        return True

    # ---- repo materialisation (orchestrator side; credentials never enter the sandbox)
    def net(self):
        if self.scm_net is None:
            from .scm.probe import ScmNet
            self.scm_net = ScmNet()
        return self.scm_net

    @staticmethod
    def scm_block(project: dict) -> dict | None:
        """The server-owned connection block (`params["scm"]`), written only by the /v1/scm/connections routes."""
        b = (project.get("params") or {}).get("scm")
        return b if isinstance(b, dict) and b.get("provider") else None

    @staticmethod
    def require_public(project: dict):
        """Refuse a private connection that cannot be cloned. ARACHNE_PRIVATE_REPOS off: every private connection
        (PrivateRepoUnsupported, the old public-only behaviour). On: a private connection without a stored token, or
        on a provider without a supported clone credential (PrivateNeedsToken)."""
        b = Service.scm_block(project)
        if not b or b.get("visibility") != "private": return
        if not private_repos_enabled(): raise PrivateRepoUnsupported()
        from .scm.probe import CLONE_USERS
        from .scm.registry import LABELS
        label = LABELS.get(b.get("provider"), "This provider")
        if b.get("provider") not in CLONE_USERS:
            raise PrivateNeedsToken(f"Private {label} repositories cannot be scanned or fixed yet (only GitHub, GitLab "
                                    "and Bitbucket). The token you added is used only to open pull requests.")
        if not b.get("token"):
            raise PrivateNeedsToken(f"This repository is private and has no token. Add a token on the Connect page, or "
                                    f"connect it with Continue with {label}, so Arachne can clone it for scans and fixes.")

    def clone_credential(self, tenant: str, project: dict) -> str | None:
        """THE clone-credential seam: the token a private connection's clone uses, or None. Delegates to
        `self.clone_credentials` (clone_credentials.CloneCredentialProvider); the default reads the per-connection
        secret after renewing an expiring GitLab/Bitbucket sign-in. A GitHub App installation-token provider plugs in
        here later without touching the clone itself."""
        from .clone_credentials import default_provider
        return (self.clone_credentials or default_provider(self)).token(str(tenant), project)

    def _clone_connection(self, block: dict, dest: Path, project: dict | None = None, manifests_only: bool = False) -> Path:
        """Hardened clone of a connected repository: the clone URL is derived again from the stored provider/host/path
        (never taken from storage), the host is DNS-checked again and pinned, https only, no redirects, no credential
        prompt or helper, no hooks. Anonymous unless ARACHNE_PRIVATE_REPOS is on AND the connection is private (or the
        anonymous clone is refused) AND it has a token: then the token goes ONLY into this one git process's
        environment as an http.extraheader scoped to the repository host (scm.probe.clone_auth_env): never into the
        URL, argv, the repo config, a log line or the work tree (.git is removed after the clone)."""
        from .scm.probe import CLONE_USERS
        from .scm.registry import from_params
        ref = from_params(block)
        private_ok = private_repos_enabled() and project is not None and ref.provider in CLONE_USERS
        token = None
        if private_ok and block.get("visibility") == "private":
            token = self._clone_token(project)
        try:
            self._git_clone(ref, dest, token, manifests_only)
        except _CloneAuthRefused as e:
            if token is not None:                    # the provider refused the saved token itself
                from .scm.registry import LABELS
                label = LABELS.get(ref.provider, "The provider")
                raise ScmReauthRequired(f"{label} refused the saved token for this repository. Reconnect {label} "
                                        f"(Continue with {label} on the Connect page) or update the token there.") from None
            if not (private_ok and block.get("token")):
                if private_ok:
                    raise PrivateNeedsToken("The repository refused an anonymous clone (it may have become private). "
                                            "Add a token on the Connect page so Arachne can clone it.") from None
                raise RuntimeError("clone failed: " + str(e)) from None
            token = self._clone_token(project)       # public at connect time, private now: retry with its token
            try:
                self._git_clone(ref, dest, token, manifests_only)
            except _CloneAuthRefused:
                raise ScmReauthRequired("The provider refused the saved token for this repository. Reconnect or "
                                        "update the token on the Connect page.") from None
        shutil.rmtree(dest / ".git", ignore_errors=True)
        strip_escaping_symlinks(dest)
        return dest

    def _clone_token(self, project: dict) -> str:
        tenant = project.get("tenant_id")
        tok = self.clone_credential(str(tenant), project) if tenant else None
        if not tok:
            raise PrivateNeedsToken("This repository is private and its token could not be found. Add the token again "
                                    "on the Connect page.")
        return tok

    # What a scan reads: the repository's top-level files only (manifests, lockfiles), plus the two directories some
    # ecosystems detect by. Everything else is never downloaded.
    SCAN_SPARSE = ("/*", "!/*/", "/.meteor/", "/.github/workflows/")      # the root-only fallback if the tree cannot be listed
    SCAN_NAMES = frozenset({
        "requirements.txt", "requirements.in", "pyproject.toml", "poetry.lock", "pipfile", "pipfile.lock",
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
        "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
        "cargo.toml", "cargo.lock", "composer.json", "composer.lock", "gemfile", "gemfile.lock",
        "packages.config", "packages.lock.json", "pubspec.yaml", "package.swift", "mix.exs", "rebar.config"})
    SCAN_SKIP_DIRS = frozenset({"node_modules", "vendor", "dist", "build", "target", "venv", ".venv", "site-packages",
                                "__pycache__", ".git", "bower_components", "third_party", ".next", ".nuxt", "out", "coverage"})
    SCAN_MAX_FILES, SCAN_MAX_DEPTH, SCAN_MAX_DIRS, SCAN_MAX_KEYS = 400, 6, 100, 800

    @classmethod
    def scan_wanted(cls, path: str) -> bool:
        """A dependency file worth fetching for a scan: right name (requirements*.txt, *.csproj and the lockfiles below),
        not inside a vendored or build directory, not deeper than SCAN_MAX_DEPTH, and with no glob characters."""
        parts = path.split("/")
        if len(parts) > cls.SCAN_MAX_DEPTH or any(c in path for c in "*?[]\\!") or any(p in cls.SCAN_SKIP_DIRS for p in parts[:-1]):
            return False
        n = parts[-1].lower()
        return n in cls.SCAN_NAMES or (n.startswith("requirements") and n.endswith(".txt")) or n.endswith(".csproj")

    def _git_clone(self, ref, dest: Path, token: str | None, manifests_only: bool = False) -> None:
        from .scm.probe import _AUTH_HINTS, clone_auth_env, git_argv, git_env, redact
        addrs = self.net().check(ref)
        base = git_argv(ref.host, addrs[0]) + ["-c", "core.hooksPath=/dev/null"]
        env = git_env()
        if token: env.update(clone_auth_env(ref, token))
        clone = ["clone", "--depth", "1"]
        if manifests_only: clone += ["--filter=blob:none", "--no-checkout"]     # history-free, no file contents yet
        steps = [base + clone + ["--", ref.clone_url, str(dest)]]
        for argv in steps:
            try:
                r = self.net().run(argv, capture_output=True, text=True, timeout=300, env=env)
            except subprocess.TimeoutExpired:
                shutil.rmtree(dest, ignore_errors=True)
                raise RuntimeError("clone failed: timed out after 300 s") from None
            if r.returncode:
                err = redact(r.stderr or "", token)[-200:]
                shutil.rmtree(dest, ignore_errors=True)
                if any(h in err.lower() for h in _AUTH_HINTS): raise _CloneAuthRefused(err)
                raise RuntimeError("clone failed: " + err)
        if manifests_only: self._fetch_scan_files(base, dest, env)

    def _fetch_scan_files(self, base: list, dest: Path, env: dict) -> None:
        """The clone has every tree but no file contents. List the paths (trees only: no blob is downloaded), keep the
        dependency files wherever they sit, and fetch just those. A repository whose tree cannot be listed falls back to
        the top-level files."""
        r = self.net().run(base + ["-C", str(dest), "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True,
                           timeout=120, env=env)
        paths = [p for p in (r.stdout or "").splitlines() if self.scan_wanted(p)][: self.SCAN_MAX_FILES] if r.returncode == 0 else []
        patterns = ["/" + p for p in sorted(paths, key=lambda p: (p.count("/"), p))] if paths else list(self.SCAN_SPARSE)
        for argv, inp in ((base + ["-C", str(dest), "sparse-checkout", "set", "--no-cone", "--stdin"], "\n".join(patterns) + "\n"),
                          (base + ["-C", str(dest), "checkout"], None)):
            rr = self.net().run(argv, capture_output=True, text=True, timeout=300, env=env, **({"input": inp} if inp else {}))
            if rr.returncode:
                shutil.rmtree(dest, ignore_errors=True)
                raise RuntimeError("clone failed: could not fetch the dependency files")

    def checkout(self, project: dict, dest: Path, token_provider=None, manifests_only: bool = False) -> Path:
        if project.get("local_path"):
            if self.forbid_local_path:   # CodeBuild fix job: a tenant-set path would copy build-container files into the sandbox
                raise PermissionError("local_path projects cannot run in the fix-job build")
            safe_copytree(project["local_path"], dest); return dest
        block = Service.scm_block(project)          # static: tests drive checkout with a stand-in `self`
        if block:
            Service.require_public(project)
            return self._clone_connection(block, dest, project, manifests_only)
        argv = ["git"]
        implicit = token_provider is None
        if implicit:   # private repos: the SCM adapter hands out its token for its own allowlisted repo only
            token_provider = getattr(self.scm, "clone_token_provider", lambda repo: None)(project["repo"])
        if token_provider:   # header only exists in this subprocess's argv, not in the repo config or the sandbox
            import base64
            try: tok = token_provider()
            except Exception:
                if not implicit: raise
                tok = None   # the fix-job build has no GitHub token by design: clone anonymously (public repos)
            if tok: argv += ["-c", "http.extraheader=Authorization: Basic " + base64.b64encode(f"x-access-token:{tok}".encode()).decode()]
        argv += ["clone", "--depth", "1", self.scm.clone_url(project["repo"]), str(dest)]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        if r.returncode: raise RuntimeError("clone failed: " + r.stderr[-200:].replace(argv[2] if len(argv) > 2 else "", "[redacted]"))
        shutil.rmtree(dest / ".git", ignore_errors=True)
        strip_escaping_symlinks(dest)   # git keeps symlinks: none may lead out of the checkout (find_affected reads it)
        return dest

    # ---- projects
    def _project(self, tenant, project_id):
        try: p = self._tenant(tenant).projects.get(str(tenant), str(project_id))
        except ScopeViolation: p = None
        if not p: raise NotFound(project_id)
        return p

    def projects(self, tenant) -> list[dict]:
        return self._tenant(tenant).projects.projects(str(tenant))

    def check_add_project(self, account_id, tenant, repo):
        """connect_repo for a new repo; re-saving an existing one is not a new connection, so its repo limit is waived
        (membership and frozen-org checks still apply)."""
        try: self.require(account_id, "connect_repo", tenant)
        except Denied as e:
            if e.decision.code != "repo_limit": raise
            if self._tenant(tenant).projects.by_repo(str(tenant), repo) is None: raise

    def add_project(self, tenant, actor, name, repo, local_path=None, params=None, account_id=None, scm_block=None,
                    provider="github") -> str:
        """Connect (or re-save) a repo; the scope names the person, whose repo-limit counter the item backend bumps.
        `params["scm"]` is server-owned: a caller's own `scm` key is dropped, and a re-save without `scm_block` keeps
        the stored one (a projects:write caller cannot flip private -> public or plant a clone URL)."""
        params = {k: v for k, v in (params or {}).items() if k != "scm"}
        if scm_block is not None:
            params["scm"] = scm_block
        else:
            existing = self._tenant(tenant).projects.by_repo(str(tenant), repo)
            if existing and self.scm_block(existing):
                params["scm"], provider = existing["params"]["scm"], existing["params"]["scm"]["provider"]
        try: pid = str(self._tenant(tenant, account_id).projects.add_project(str(tenant), name, repo, local_path, params,
                                                                             provider))
        except NotFound: raise
        except LookupError: raise NotFound(tenant)        # the item backend: no such tenant
        self.audit(str(tenant), actor, "project.upsert", pid, {"repo": repo})
        return pid

    def project_by_repo(self, tenant, repo) -> dict | None:
        return self._tenant(tenant).projects.by_repo(str(tenant), repo)

    def webhook_first_seen(self, tenant, delivery_id) -> bool:
        return self._tenant(tenant).webhook_deliveries.first_seen(str(tenant), delivery_id)

    # ---- findings
    def findings(self, tenant) -> list[dict]:
        """All of the tenant's findings with their project's name, most urgent first (KEV, then EPSS, then newest)."""
        repos, t = self._tenant(tenant), str(tenant)
        names = {str(p["id"]): p["name"] for p in repos.projects.projects(t)}
        out, cursor = [], None
        while True:
            page, cursor = repos.findings.list(t, limit=1000, cursor=cursor)
            # a disconnected repository's findings stay stored (history) but are no longer listed
            out += [{**f, "project_name": names[str(f["project_id"])]} for f in page if str(f["project_id"]) in names]
            if cursor is None: break
        out.sort(key=lambda f: (bool(f["kev"]), float(f["epss"] or 0), str(f["created_at"])), reverse=True)
        return out

    def project_findings(self, tenant, project_id, advisories) -> list[dict]:
        ids, repos, t, out, cursor = set(advisories), self._tenant(tenant), str(tenant), [], None
        while True:
            page, cursor = repos.findings.list(t, project_id=str(project_id), limit=1000, cursor=cursor)
            out += [{k: f[k] for k in ("package", "version", "fix_state", "fixed_versions")} for f in page if f["advisory"] in ids]
            if cursor is None: return out

    # ---- find_affected (driver scan from declarations; no install, no sandbox)
    def find_affected(self, tenant, project_id) -> list[dict]:
        return self._scan(tenant, project_id)[0]

    def _scan(self, tenant, project_id) -> tuple[list[dict], dict]:
        """(findings, what the scan saw). Every folder that holds a dependency file is checked as its own location
        (the repository root first); `locations` lists each with its ecosystem, pinned-dependency count and findings, so
        an empty result can say WHY it is empty."""
        proj = self._project(tenant, project_id)
        self.require_public(proj)
        deps, out, locs = [], [], []
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = Path(self.checkout(proj, Path(t) / "r", manifests_only=True))     # a scan reads only dependency files
            dirs = sorted({str(p.parent.relative_to(repo)) for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts},
                          key=lambda d: (d != ".", d.count("/"), d))[: self.SCAN_MAX_DIRS]
            seen = set()
            for d in dirs:
                root = repo if d == "." else repo / d
                eco = ecosystems.detect(root)
                if not eco: continue
                ldeps, n_found, skipped, keys = list(eco.declared_deps(root)), 0, 0, set()
                for dep in ldeps:
                    try: matches = list(self.vulns.lookup(dep.ecosystem, dep.name, dep.version))
                    except ValueError:                    # a version the matcher cannot read: skip it, keep scanning
                        skipped += 1; continue
                    for m in matches:
                        n_found += 1
                        keys.add(f"{dep.name}|{dep.version}|{m.advisory.id}")
                        key = (dep.name, dep.version, m.advisory.id)
                        if key in seen: continue
                        seen.add(key)
                        out.append({"package": dep.name, "version": dep.version, "direct": dep.direct, "advisory": m.advisory.id,
                                    "summary": m.advisory.summary, "fix_state": m.fix_state.value, "fixed_versions": m.fixed_versions,
                                    **self.vulns.enrich(m), "source": m.advisory.source, "license": m.advisory.license,
                                    "_severity": m.advisory.severity, "path": d})
                deps += ldeps
                locs.append({"path": d, "ecosystem": getattr(eco, "name", type(eco).__name__),
                             "manifests": [f for f in getattr(eco, "manifest_files", ()) if (root / f).exists()][:4],
                             "dependencies": len(ldeps), "findings": n_found, "skipped": skipped, "keys": sorted(keys)[:200]})
        repos, tid, pid = self._tenant(tenant), str(tenant), str(project_id)
        for f in out:
            sev, f = f.pop("_severity"), {k: v for k, v in f.items() if k != "path"}
            try: repos.findings.upsert(tid, pid, {**f, "severity": sev})
            except ScopeViolation:      # a value that cannot be a key part ('#'): reported, not stored
                obs.log(log, logging.WARNING, "finding not stored", package=f["package"], advisory=f["advisory"])
        self._record_inventory(repos, tid, pid, deps)
        budget = self.SCAN_MAX_KEYS                       # the scan state lives on the project item: keep it small
        for l in locs:
            l["keys"], budget = l["keys"][:budget], max(0, budget - len(l["keys"]))
        meta = {"ecosystem": locs[0]["ecosystem"] if locs else None, "manifests": locs[0]["manifests"] if locs else [],
                "dependencies": sum(l["dependencies"] for l in locs), "skipped": sum(l["skipped"] for l in locs),
                "locations": locs[:100]}
        return out, meta

    # ---- background scans: the request returns at once; the scan runs elsewhere and records its state on the project
    SCAN_STALE_SECONDS = 600

    def scan_state(self, tenant, project_id) -> dict:
        s = (self._project(tenant, project_id).get("params") or {}).get("scan")
        if not isinstance(s, dict): return {"status": "idle"}
        if s.get("status") == "running" and time.time() - float(s.get("started", 0)) > self.SCAN_STALE_SECONDS:
            return {"status": "error", "code": "scan_timeout", "detail": "The scan did not finish. Try again."}
        return s

    def _scan_save(self, tenant, proj, state: dict) -> None:
        block = self.scm_block(proj)
        self.add_project(tenant, "scan", proj["name"], proj["repo"], proj.get("local_path"),
                         {**(proj.get("params") or {}), "scan": state}, scm_block=block,
                         provider=(block or {}).get("provider", "github"))

    def start_scan(self, tenant, project_id) -> dict:
        """Mark the scan running and hand it to the launcher (a separate Lambda invocation in production, a thread
        locally). Refuses at once what a scan could never do (a private repository that is not enabled/has no token)."""
        proj = self._project(tenant, project_id)
        self.require_public(proj)
        cur = self.scan_state(tenant, project_id)
        if cur.get("status") == "running": return cur
        state = {"status": "running", "started": time.time()}
        self._scan_save(tenant, proj, state)
        launch = self.scan_launcher or (lambda t, p: threading.Thread(target=self.run_scan, args=(t, p), daemon=True).start())
        try:
            launch(str(tenant), str(project_id))
        except Exception as e:
            obs.log(log, logging.ERROR, "scan launch failed", error=type(e).__name__)
            err = {"status": "error", "code": "scan_unavailable", "detail": "Could not start the scan. Try again in a moment."}
            self._scan_save(tenant, proj, err)
            return err
        return state

    def run_scan(self, tenant, project_id) -> dict:
        """The scan itself; always ends by recording done or error on the project (never leaves it 'running')."""
        try:
            proj = self._project(tenant, project_id)
        except NotFound:
            return {"status": "error", "code": "not_found"}
        started = float((self.scan_state(tenant, project_id) or {}).get("started", time.time()))
        try:
            out, meta = self._scan(tenant, project_id)
            state = {"status": "done", "started": started, "finished": time.time(), "count": len(out), **meta}
        except PrivateRepoUnsupported as e:
            state = {"status": "error", "started": started, "code": e.code, "detail": str(e)}
        except CloneCredentialUnavailable:
            state = {"status": "error", "started": started, "code": "scm_unavailable",
                     "detail": "Could not read the repository's saved token just now. Try again in a moment."}
        except Exception as e:
            obs.log(log, logging.ERROR, "scan failed", project=str(project_id), error=type(e).__name__, detail=str(e)[:200])
            state = {"status": "error", "started": started, "code": "scan_failed",
                     "detail": "The scan could not read this repository. Check that it exists and try again."}
        try: self._scan_save(tenant, proj, state)
        except Exception as e: obs.log(log, logging.ERROR, "scan state not saved", error=type(e).__name__)
        return state

    def scan_report(self, tenant, project_id) -> tuple[str, str]:
        """(file name, Markdown) for the project's last finished scan. No scan, no report (ValueError)."""
        from . import report
        proj = self._project(tenant, project_id)
        st = self.scan_state(tenant, project_id)
        if st.get("status") != "done":
            raise ValueError("Run a scan first: the report is built from the last finished scan.")
        fs = [f for f in self.findings(tenant) if str(f.get("project_id")) == str(project_id)]
        name = re.sub(r"[^A-Za-z0-9._-]+", "-", proj["name"]).strip("-.")[:60] or "report"
        return f"arachne-report-{name}.md", report.build(proj["name"], proj["repo"], st, fs)

    @staticmethod
    def _record_inventory(repos, tid, pid, deps):
        """The project's dependency inventory: the advisory fan-out index (item backends; Postgres has none)."""
        for d in deps:
            try: repos.findings.upsert_inventory(tid, pid, d.ecosystem, d.name, d.version)
            except Unsupported: return
            except (ScopeViolation, ValueError):
                obs.log(log, logging.WARNING, "dependency not indexed", package=d.name)

    def propose_version(self, tenant, project_id, package, path="") -> dict:
        proj = self._project(tenant, project_id); params = proj.get("params") or {}
        sub = clean_subpath(path)
        pol = R.Policy(**{k: v for k, v in params.get("policy", {}).items() if k in R.Policy.__dataclass_fields__})
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = self.checkout(proj, Path(t) / "r")
            if sub: repo = repo / sub
            if not repo.is_dir(): raise NotFound(sub)
            eco = ecosystems.detect(repo)
            d = next((x for x in eco.declared_deps(repo) if x.name == package.lower()), None) if eco else None
            if not d: raise NotFound(package)
            return R.resolve(self.vulns, eco.osv_name, d.name, d.version, self.registry.versions(eco.osv_name, d.name), pol).to_dict()

    # ---- advisory explanations (the shared, advisory-only cache: system writes only, never tenant data; Ruling 30)
    def cached_explanation(self, advisory_id, version) -> dict | None:
        """The shared explanation of this advisory version (`body["version"]` equals `version`), or None (no cache on
        this backend, none yet, another version, or no version given)."""
        if not version: return None
        try: body = self._system("advisory-explain").advisories.get_explanation(f"{advisory_id}#{EXPLAIN_MODEL}")
        except (Unsupported, ScopeViolation, ValueError): return None
        return body if body and body.get("version") == version else None

    def cache_explanation(self, advisory_id, body: dict) -> None:
        """Store an advisory-only explanation for everyone. Written through a SystemScope repo, so no tenant scope can
        ever write the shared cache (cache poisoning across tenants); callers must never put tenant data in `body`."""
        try: self._system("advisory-explain").advisories.put_explanation(f"{advisory_id}#{EXPLAIN_MODEL}", body)
        except (Unsupported, ScopeViolation, ValueError): pass

    # ---- jobs
    def jobs(self, tenant, limit=100) -> list[dict]:
        return self._tenant(tenant).jobs.list(str(tenant), limit)

    def job(self, tenant, job_id) -> dict | None:
        try: jid = _uuid(job_id)
        except NotFound: return None
        return self._tenant(tenant).jobs.get(str(tenant), jid)

    def job_events(self, tenant, job_id) -> list[dict]:
        return self._tenant(tenant).jobs.events(str(tenant), _uuid(job_id))

    def job_approvals(self, tenant, job_id) -> dict:
        repos, t, j = self._tenant(tenant), str(tenant), _uuid(job_id)
        return {k: a["status"] for k in APPROVAL_KINDS if (a := repos.approvals.get(t, j, k)) is not None}

    def _enqueue(self, repos, tenant, project_id, key, params, job_id=None, account_id=None):
        """jobs.enqueue with the port's refusals in Service terms. Given a person, the port reserves their use itself
        (in the enqueue transaction on items; reserve-then-insert on Postgres), so nothing else reserves."""
        try:
            return repos.jobs.enqueue(tenant, project_id, key, params, job_id=job_id, account_id=account_id)
        except Forbidden:
            raise Denied(Decision(False, "org_frozen", {"tenant_id": tenant}))
        except NotFound:
            raise
        except LookupError:
            raise NotFound(project_id)

    def _quota_refusal(self, account_id, tenant, e: QuotaExhausted):
        d = self.entitlements.can(account_id, "submit_job", tenant_id=tenant)
        d = d if not d.allowed else quota_decision(e.resets_at)        # plan-specific code when known
        obs.QUOTA_REFUSALS.labels(d.code).inc()
        return Denied.of(d)

    def submit(self, tenant, project_id, actor, idempotency_key, strategy="resolver_agent", use_pack=True, approved_majors=(),
               account_id=None, supersedes=None, path=""):
        """Enqueue a remediation job drawing on `account_id`'s allowance: entitlement check, then ONE enqueue that
        reserves the use against the new job id. `supersedes` (an approved major-bump re-run) first moves that job's
        held use to the new job id in one ledger transaction (transfer), which the enqueue then finds already held.
        Without a person, only the dev/testbed/test profiles run the job unmetered."""
        tenant, project_id = str(tenant), str(project_id)
        params = {"strategy": strategy, "use_pack": use_pack, "approved_majors": list(approved_majors)}
        path = clean_subpath(path)
        if path: params["path"] = path                    # the folder inside the repository the fix runs in
        if account_id is None:
            if is_prod(): raise PermissionError("account required")
            self.require_public(self._project(tenant, project_id))
            jid, created = self._enqueue(self._tenant(tenant), tenant, project_id, idempotency_key, params)
        elif not self.metered:
            if is_prod(): raise RuntimeError("metering is not configured")
            params["account_id"] = str(account_id)               # recorded, never reserved: unmetered
            self.require_public(self._project(tenant, project_id))
            jid, created = self._enqueue(self._tenant(tenant, account_id), tenant, project_id, idempotency_key, params)
        else:
            aid = str(account_id); params["account_id"] = aid
            repos = self._tenant(tenant, aid)
            # Authorisation first: an idempotency hit must not reveal a key's existence to a caller who is not
            # allowed to submit here (non-member, frozen org). Only a quota refusal falls through to the
            # idempotent-retry lookup, since retrying an already-accepted job costs nothing.
            try: self.require(aid, "submit_job", tenant)
            except Denied as e:     # a re-run's quota is settled by the transfer; membership/frozen still refuse
                if e.decision.code in QUOTA_CODES:
                    existing = repos.jobs.find(tenant, idempotency_key)
                    if existing: return existing, False
                if supersedes is None or e.decision.code not in QUOTA_CODES:
                    obs.QUOTA_REFUSALS.labels(e.decision.code).inc(); raise
            existing = repos.jobs.find(tenant, idempotency_key)
            if existing: return existing, False          # idempotent retry: no second reservation
            self.require_public(self._project(tenant, project_id))   # not_found / private BEFORE any reservation
            new_id = str(uuid.uuid4())
            if supersedes is not None:
                try:   # tenant_id: the reaper checks the new job's liveness through it (Ruling 25/28)
                    repos.ledger.transfer(aid, str(supersedes), new_id, "superseded", tenant_id=tenant)
                except QuotaExhausted as e:     # the re-run's held use was already freed and the month is full
                    raise self._quota_refusal(aid, tenant, e)
            try:
                jid, created = self._enqueue(repos, tenant, project_id, idempotency_key, params, job_id=new_id, account_id=aid)
            except QuotaExhausted as e:         # lost a race since the check
                raise self._quota_refusal(aid, tenant, e)
            except Exception:
                if supersedes is not None: self._settler().release(aid, new_id, "enqueue_failed")
                raise
            if supersedes is not None and not created: self._settler().release(aid, new_id, "duplicate")
        if created: self.audit(tenant, actor, "job.submit", jid, params)
        return jid, created

    def execute_job(self, job: dict, sandbox_factory=None) -> dict:
        """Run the pipeline for a claimed job and persist results. Called by the worker (tenant scope of the job).
        `sandbox_factory` (else `self.sandbox_factory`) builds the sandbox every install/build/test gate runs in. In
        prod one is mandatory: without it the pipeline would use LocalProcessSandbox, which has no egress control."""
        factory = sandbox_factory if sandbox_factory is not None else self.sandbox_factory
        if factory is None and is_prod():
            raise SandboxRequired("refusing to run a fix job in prod without an explicit sandbox factory "
                                  "(fix jobs run in CodeBuild: remediation.codebuild_job)")
        tenant, jid = str(job["tenant_id"]), str(job["id"])
        repos = self._tenant(tenant)
        proj = self._project(tenant, str(job["project_id"])); p = job["params"] or {}
        pol = R.Policy(**{k: v for k, v in (proj.get("params") or {}).get("policy", {}).items() if k in R.Policy.__dataclass_fields__})
        ctx = Ctx(self.vulns, self.registry, self.registry_url, self.kb_root, self.llm, pol, self.workspace_root,
                  set(p.get("approved_majors", [])), on_event=lambda s, m, **k: repos.jobs.event(tenant, jid, s, m),
                  sandbox_factory=factory)
        with tempfile.TemporaryDirectory(dir=self.workspace_root) as t:
            repo = self.checkout(proj, Path(t) / "r")
            sub = clean_subpath(p.get("path"))
            root = repo / sub if sub else repo
            if sub and not (root.resolve().is_relative_to(repo.resolve()) and root.is_dir()):
                ev = {"repo": proj["name"], "strategy": p.get("strategy"), "stages": [], "gates": [], "findings": [], "plan": [],
                      "outcome": "failed", "confidence": "none", "diff": "", "versions": {}, "generated_tests": [],
                      "error": f"the folder {sub!r} does not exist in the repository"}
            else:
                ev = relocate_evidence(run_pipeline(root, ctx, Strategy(p.get("strategy", "resolver_agent"), p.get("use_pack", True))), sub)
        for g in ev.get("gates", []): obs.GATES.labels(g["name"], g["status"]).inc()
        obs.JOBS.labels(ev["outcome"]).inc()
        kind = {"needs_approval": "major_bump", "verified": "open_pr"}.get(ev["outcome"])
        if kind: repos.approvals.insert(tenant, jid, kind, "pipeline")
        self._settle(job, ev["outcome"])
        return ev

    # ---- approvals (human gate)
    def decide(self, tenant, job_id, kind, approve: bool, actor, note=""):
        tenant, job_id = str(tenant), _uuid(job_id)
        repos = self._tenant(tenant)
        try: ok = repos.approvals.decide(tenant, job_id, kind, "approved" if approve else "rejected", actor, note)
        except ScopeViolation: ok = False
        if not ok: raise NotFound("no pending approval")
        self.audit(tenant, actor, f"approval.{'approved' if approve else 'rejected'}", job_id, {"kind": kind, "note": note})
        job = repos.jobs.get(tenant, job_id)
        if not approve:
            if job: self.release_usage(job, f"rejected_{kind}")
        elif kind == "major_bump":
            # the approved re-run is the same logical use: its held use moves to the re-run in one transaction. If the
            # re-run is refused (frozen org, membership, quota) the approval goes back to pending so it can be retried.
            try:
                if job is None: raise NotFound(job_id)
                pkgs = (job["result"] or {}).get("needs_approval_for", [])
                return self.submit(tenant, str(job["project_id"]), actor, f"{job_id}:approved-majors", (job["params"] or {}).get("strategy", "resolver_agent"),
                                   (job["params"] or {}).get("use_pack", True), pkgs, account_id=self.job_account(job), supersedes=job_id,
                                   path=(job["params"] or {}).get("path", ""))
            except Exception as e:
                self._reopen_approval(tenant, job_id, kind, actor, e)
                raise
        return None

    def _reopen_approval(self, tenant, job_id, kind, actor, error):
        self._tenant(tenant).approvals.reopen(str(tenant), job_id, kind)
        self.audit(tenant, actor, "approval.reopened", job_id,
                   {"kind": kind, "reason": error.decision.code if isinstance(error, Denied) else type(error).__name__})

    def approvals(self, tenant, status="pending"):
        return self._tenant(tenant).approvals.list(str(tenant), status)

    # ---- open_pr: only the orchestrator pushes, only the verified diff, only when a person with pr:open asks for it
    def open_pr(self, tenant, job_id, actor, account_id=None):
        self.require(account_id, "open_pr", tenant)
        tenant = str(tenant)
        job = self.job(tenant, job_id)
        if not job or job["status"] != "done": raise NotFound(job_id)
        job_id = str(job["id"])
        ev = job["result"] or {}
        if ev.get("outcome") != "verified": raise NotApproved(f"job outcome is {ev.get('outcome')}; only verified fixes can open a PR")
        # Review and approval of the change happen on the git host; asking for the PR is the person's decision here,
        # recorded on the job's open_pr approval. A fix that was rejected stays rejected.
        approvals = self._tenant(tenant).approvals
        state = (approvals.get(tenant, job_id, "open_pr") or {}).get("status")
        if state == "pending" and approvals.decide(tenant, job_id, "open_pr", "approved", actor, "opened a pull request"):
            self.audit(tenant, actor, "approval.approved", job_id, {"kind": "open_pr", "note": "opened a pull request"})
            state = "approved"
        elif state == "pending":                       # decided by someone else in between
            state = (approvals.get(tenant, job_id, "open_pr") or {}).get("status")
        if state != "approved": raise NotApproved("this fix was rejected or cannot open a pull request")
        if is_prod() and self.job_account(job) is None:     # a PR is a use: prod never opens one nobody is billed for
            raise PermissionError("job has no account to bill; resubmit it with an account")
        proj = self._project(tenant, str(job["project_id"]))
        scm, repo, connection = self._pr_adapter(tenant, proj)
        import re as _re
        slug = _re.sub(r"[^a-z0-9._-]+", "-", proj["name"].lower()).strip("-.")[:50] or "fix"
        branch = f"remediation/{job_id[:8]}-{slug}"
        try:
            base, sha = scm.default_branch_sha(repo)
            if connection and hasattr(scm.guard, "base_branch"): scm.guard.base_branch = base   # the PR may target only it
            scm.push_branch(repo, branch, ev["changed_files"], sha, f"Remediate vulnerable dependencies (job {job_id[:8]})")
            bundle = evidence.bundle(ev, job_id)
            pr = scm.open_pull_request(repo, branch, base, f"[remediation] fix {', '.join(ev['versions'])}", bundle["markdown"])
        except PrUnavailable:
            raise
        except Exception as e:
            if not connection: raise
            from .scm.registry import LABELS
            obs.log(log, logging.WARNING, "connection PR failed", job=job_id, error=type(e).__name__)
            raise PrUnavailable(f"{LABELS.get(connection, 'The provider')} refused the pull request "
                                f"({str(e)[:160]}). The verified fix is available as a patch.") from None
        self.audit(tenant, actor, "pr.open", job_id, {"url": pr.url, "created": pr.created})
        self._consume(job)
        return pr

    def _pr_adapter(self, tenant, proj):
        """(adapter, repo argument, provider or None). A connected repository uses its own adapter and its own token
        (Secrets Manager, read here at use time, for that one repository); anything else uses the operator SCM."""
        block = self.scm_block(proj)
        if not block:
            return self.scm, proj["repo"], None
        from .scm.registry import PR_CAPABLE, build_adapter, from_params
        from .secrets import scm_secret_name
        ref = from_params(block)
        if ref.provider not in PR_CAPABLE:
            raise PrUnavailable("Any Git connections have no pull request API. Download the patch and apply it.")
        if not block.get("token") or self.secret_store is None:
            raise PrUnavailable("This connection has no token, so Arachne cannot open a pull request. Add a token "
                                "on the Connect page, or download the patch.")
        name, store = scm_secret_name(str(tenant), str(proj["id"])), self.secret_store
        return build_adapter(ref, lambda: store.get(name), client=self.scm_http), ref.repo_id, ref.provider

    def job_patch(self, tenant, job_id) -> tuple[str, str]:
        """(filename, text) of a verified job's unified diff with `git apply` instructions: the export that keeps a
        verified fix usable when no pull request can be opened."""
        job = self.job(tenant, job_id)
        if not job or job["status"] != "done": raise NotFound(job_id)
        ev = job["result"] or {}
        if ev.get("outcome") != "verified" or not ev.get("diff"):
            raise NotApproved("only verified fixes can be exported")
        jid = str(job["id"]); fname = f"arachne-{jid[:8]}.patch"
        try: repo = self._project(tenant, str(job["project_id"]))["repo"]
        except NotFound: repo = "(disconnected repository)"
        head = (f"Arachne verified fix - job {jid}\nRepository: {repo}\nUpgrades: {', '.join(ev.get('versions') or [])}\n\n"
                f"Apply from the repository root on a new branch:\n"
                f"  git switch -c remediation/{jid[:8]}\n  git apply --check {fname} && git apply {fname}\n"
                f"  git commit -am \"Remediate vulnerable dependencies (Arachne job {jid[:8]})\"\n"
                f"then push and open a pull/merge request as usual.\n\n")
        gen = [t["path"] for t in ev.get("generated_tests") or []]
        if gen: head += "Includes generated smoke tests (deterministic, not behavioural coverage): " + ", ".join(gen) + "\n\n"
        return fname, head + ev["diff"]

    def _consume(self, job):
        """The PR exists: count the use (idempotent; a second open_pr counts nothing) against the job's stored account
        and allowance key. A released reservation is logged and counted by the ledger (usage_lost_consume_total); a
        failure here never hides the PR."""
        aid = self.job_account(job)
        if not aid or not self.metered: return
        led, jid, ek = self._settler(), str(job["id"]), job.get("email_key")
        try:
            if led.consume(aid, jid, email_key=ek) and self.billing is not None and led.is_overage(aid, jid, email_key=ek):
                self.billing.report_overage(aid, jid)
        except Exception as e:
            obs.USAGE_LOST_CONSUME.inc()
            obs.log(log, logging.WARNING, "usage consume failed after PR", job=jid, error=str(e))
