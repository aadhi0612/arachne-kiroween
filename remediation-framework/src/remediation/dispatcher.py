"""Fix-job dispatcher: the ONLY thing the scheduled worker Lambda does with a job is claim it and start one CodeBuild
build for it (spec 4.3, Appendix C: fix jobs run in CodeBuild, never in Lambda, because Lambda cannot restrict which
package registries a job reaches). This module never calls Service.execute_job or the pipeline.

Lease handoff: the Lambda claims the job under a fresh owner id `codebuild-<hex>` with a lease long enough to cover
CodeBuild queueing, provisioning and the image pull (DISPATCH_LEASE_SECONDS, default 900), and passes TENANT_ID,
JOB_ID and LEASE_OWNER to the build as environment overrides. The build (remediation.codebuild_job) re-reads the job,
runs it only while it still holds that lease, heartbeats, and completes or fails it through the same storage ports.
A build that never starts its Python step (image pull failure, build timeout) leaves the lease to expire; the next
dispatcher pass reaps it (requeue with backoff, or dead after max_attempts), exactly like a crashed worker.
"""
from __future__ import annotations

import json
import logging
import os
import uuid

from . import obs
from .store.scopes import SystemScope

log = logging.getLogger("remediation.dispatcher")
OWNER_PREFIX = "codebuild-"
DEFAULT_DISPATCH_LEASE = 900


def redact_creds(text: str) -> str:
    import re
    return re.sub(r"(?i)(AccessKeyId|SecretAccessKey|SessionToken)\W+[A-Za-z0-9/+=]{8,}", r"\1 [redacted]", text)[:300]


class DispatchConfigError(RuntimeError):
    pass


def build_env(job: dict, owner: str) -> list[dict]:
    """CodeBuild environmentVariablesOverride for one job: ids only, never a credential."""
    return [{"name": "TENANT_ID", "value": str(job["tenant_id"]), "type": "PLAINTEXT"},
            {"name": "JOB_ID", "value": str(job["id"]), "type": "PLAINTEXT"},
            {"name": "LEASE_OWNER", "value": owner, "type": "PLAINTEXT"}]


class CodeBuildDispatcher:
    """`max_builds` mirrors the project's concurrent_build_limit (FIX_JOB_MAX_BUILDS): StartBuild REJECTS a build over
    that limit, and a rejected start costs the job an attempt (q.fail), so the dispatcher checks the project's
    in-flight builds first and leaves jobs queued when it is full. 0 = no check."""
    def __init__(self, service, project: str, codebuild=None, lease_seconds: int = DEFAULT_DISPATCH_LEASE,
                 max_builds: int = 0):
        if not project:
            raise DispatchConfigError("FIX_JOB_PROJECT (the CodeBuild fix-job project) is required; jobs never run in-process")
        self.svc, self.project, self.lease, self.max_builds = service, project, int(lease_seconds), int(max_builds)
        self.q = service.storage.bind(SystemScope("dispatcher")).jobs
        self._codebuild = codebuild

    def clone_env(self, job: dict) -> list[dict]:
        """Build env entries that let the job clone ITS private repository and nothing else: temporary credentials from
        assuming TENANT_SECRET_READER_ROLE_ARN with a session policy limited to that one secret (15 minutes). [] for a
        public repo, a repo without a stored token, or when private repositories are off. The build role itself has
        no tenant-secret access. A failure raises (the caller requeues the job with backoff)."""
        from .service import private_repos_enabled
        role = os.environ.get("TENANT_SECRET_READER_ROLE_ARN", "")
        if not private_repos_enabled() or not role: return []
        tenant, pid = str(job["tenant_id"]), str(job["project_id"])
        proj = self.svc._project(tenant, pid)
        b = self.svc.scm_block(proj) or {}
        if b.get("visibility") != "private" or not b.get("token"): return []
        self.svc.require_public(proj)                         # provider supported, token present
        refresh = getattr(self.svc, "clone_refresh", None)
        if refresh: refresh(tenant, proj)                     # a token with at least an hour left
        from .secrets import scm_secret_name
        name = scm_secret_name(tenant, pid)
        region, acct = os.environ.get("AWS_REGION", "us-east-1"), self.sts_account()
        policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                  "Resource": f"arn:aws:secretsmanager:{region}:{acct}:secret:{name}-??????"}]}
        r = self.sts.assume_role(RoleArn=role, RoleSessionName=("job-" + str(job["id"]))[:64], DurationSeconds=900,
                                 Policy=json.dumps(policy))["Credentials"]
        return [{"name": "CLONE_SECRET_NAME", "value": name, "type": "PLAINTEXT"},
                {"name": "CLONE_AWS_ACCESS_KEY_ID", "value": r["AccessKeyId"], "type": "PLAINTEXT"},
                {"name": "CLONE_AWS_SECRET_ACCESS_KEY", "value": r["SecretAccessKey"], "type": "PLAINTEXT"},
                {"name": "CLONE_AWS_SESSION_TOKEN", "value": r["SessionToken"], "type": "PLAINTEXT"}]

    @property
    def sts(self):
        if getattr(self, "_sts", None) is None:
            from .aws import client
            self._sts = client("sts")
        return self._sts

    @sts.setter
    def sts(self, c): self._sts = c

    def sts_account(self) -> str:
        return os.environ.get("AWS_ACCOUNT_ID") or self.sts.get_caller_identity()["Account"]

    @property
    def codebuild(self):
        if self._codebuild is None:
            from .aws import client
            self._codebuild = client("codebuild")
        return self._codebuild

    @codebuild.setter
    def codebuild(self, client):
        self._codebuild = client

    def reap(self) -> None:
        """Expired leases back to the queue (or dead), stale usage reservations released (+ billing sweep)."""
        self.q.reap()
        try:
            self.svc.reap_usage()
        except Exception as e:
            obs.log(log, logging.ERROR, "usage reap crashed", error=str(e))

    def capacity(self) -> int | None:
        """How many more builds may start now: None = unlimited (max_builds 0), else max_builds minus the project's
        builds that are not complete (queued or running), from its 100 newest builds. Fails closed: 0 when CodeBuild
        cannot be read, so a broken read leaves jobs queued instead of burning their attempts."""
        if self.max_builds <= 0:
            return None
        try:
            ids = self.codebuild.list_builds_for_project(projectName=self.project, sortOrder="DESCENDING").get("ids", [])[:100]
            builds = self.codebuild.batch_get_builds(ids=ids).get("builds", []) if ids else []
        except Exception as e:
            obs.log(log, logging.ERROR, "build capacity check failed", error=str(e))
            return 0
        return max(0, self.max_builds - sum(1 for b in builds if not b.get("buildComplete", True)))

    def dispatch_one(self) -> str:
        """Claim the next due job and start its build. "idle" (nothing due), "dispatched", or "start_failed"."""
        owner = OWNER_PREFIX + uuid.uuid4().hex
        job = self.q.claim(owner, self.lease)
        if not job:
            return "idle"
        return self.dispatch(job, owner)

    def dispatch(self, job: dict, owner: str) -> str:
        tenant, jid = str(job["tenant_id"]), str(job["id"])
        try:
            env_over = build_env(job, owner) + self.clone_env(job)
            r = self.codebuild.start_build(projectName=self.project, environmentVariablesOverride=env_over,
                                           idempotencyToken=owner)
        except Exception as e:     # throttled, quota, misconfigured: give the slot back, retry with backoff
            res = self.q.fail(tenant, jid, owner, f"codebuild StartBuild failed: {type(e).__name__}: {redact_creds(str(e))}")
            obs.log(log, logging.ERROR, "dispatch failed", job=jid, action=res, error=str(e))
            if res == "dead":
                try:
                    self.svc.release_usage(job, "dead")
                except Exception as e2:
                    obs.log(log, logging.ERROR, "usage release failed", job=jid, error=str(e2))
            return "start_failed"
        build_id = (r.get("build") or {}).get("id", "?")
        try:
            self.q.event(tenant, jid, "dispatch", f"codebuild build {build_id}")
        except Exception as e:     # the build is running; a missing event must not fail the dispatch
            obs.log(log, logging.WARNING, "dispatch event not recorded", job=jid, error=str(e))
        obs.log(log, logging.INFO, "job dispatched", job=jid, build=build_id)
        return "dispatched"
