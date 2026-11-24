"""CodeBuild fix-job entrypoint: `python -m remediation.codebuild_job` inside the fix-job build (infra/mvp/codebuild.tf,
infra/mvp/buildspec/fix-job.yml). Runs ONE job that the dispatcher Lambda (remediation.dispatcher) claimed and handed
over through the TENANT_ID, JOB_ID and LEASE_OWNER environment overrides.

- The sandbox is explicit and strict: JOB_SANDBOX=docker plus the toolchain/proxy settings (job_sandbox.factory_from_env)
  or the process exits before it touches the store. There is no LocalProcessSandbox fallback on this path.
- It refuses to run as root: the buildspec drops to the unprivileged uid the toolchain images use, so the sandbox
  containers (`--user <our uid>`) are unprivileged and can write the job's work tree.
- It runs the job only while it still holds the dispatcher's lease (status running, lease_owner == LEASE_OWNER), so a
  late or duplicated build after a reap and re-dispatch is a no-op.
- Completion: this process writes the result itself through the existing storage ports (Worker.run_claimed:
  heartbeat, execute_job, complete / fail + usage release), the same code path the in-process worker uses. No
  EventBridge completion handler: a build that dies before completing leaves its lease to expire and the dispatcher's
  reaper requeues it.

Exit status (the build's SUCCEEDED/FAILED, for monitoring only; the job's state is already in the store): 0 when the
job completed (any pipeline outcome, including "failed") or was not ours to run; 1 when it hit an infrastructure
failure (requeued for retry or dead-lettered) or lost its lease; 2 on a configuration error.
"""
from __future__ import annotations

import logging
import os
import sys
import uuid

from . import obs
from .dispatcher import OWNER_PREFIX
from .job_sandbox import SandboxConfigError, factory_from_env

log = logging.getLogger("remediation.codebuild_job")
LEASE_SECONDS = 300


class JobConfigError(RuntimeError):
    pass


def public_registries() -> dict:
    """Ecosystem -> public registry base URL (what the testbed's real runs use). The sandbox reaches them only via the
    allowlisting proxy; the orchestrator's own metadata reads (MultiRegistry) go direct."""
    from .testbed import REAL_REGISTRIES
    return {**REAL_REGISTRIES, "maven": "https://repo1.maven.org/maven2", "cargo": "https://crates.io",
            "composer": "https://repo.packagist.org", "bundler": "https://rubygems.org", "nuget": "https://api.nuget.org"}


def job_ids(env) -> tuple[str, str, str]:
    """(tenant, job, lease owner) from the build's environment overrides, validated."""
    tenant, jid, owner = env.get("TENANT_ID", ""), env.get("JOB_ID", ""), env.get("LEASE_OWNER", "")
    try:
        tenant, jid = str(uuid.UUID(tenant)), str(uuid.UUID(jid))
    except ValueError:
        raise JobConfigError("TENANT_ID and JOB_ID must be uuids") from None
    if not owner.startswith(OWNER_PREFIX) or len(owner) > 128:
        raise JobConfigError("LEASE_OWNER must be a dispatcher lease owner id")
    return tenant, jid, owner


def run_job(svc, tenant: str, jid: str, owner: str, sandbox_factory, lease_seconds: int = LEASE_SECONDS) -> str:
    """Run the claimed job if this build still holds its lease. Returns "not_held" or Worker.run_claimed's result."""
    if sandbox_factory is None:
        raise SandboxConfigError("the fix-job runner needs an explicit sandbox factory")
    from .worker import Worker
    w = Worker(svc, worker_id=owner, lease_seconds=lease_seconds, usage_reap_every=0)
    job = w.q.get(tenant, jid)
    if job is None or job["status"] != "running" or job.get("locked_by") != owner:
        obs.log(log, logging.WARNING, "job not held by this build; nothing to run", job=jid,
                status=(job or {}).get("status"))
        return "not_held"
    if not w.q.heartbeat(tenant, jid, owner, lease_seconds):    # swap the long dispatch lease for a heartbeat lease
        return "not_held"
    return w.run_claimed(job, owner, sandbox_factory=sandbox_factory)


def ecr_login(env, ecr=None, run=None) -> int:
    """`docker login` to the toolchain registry (TOOLCHAIN_IMAGE_REPO's host) with the build role's ECR token, for the
    unprivileged runner's DOCKER_CONFIG (the sandbox pulls toolchain images lazily). The password goes over stdin."""
    import base64
    import subprocess  # nosec B404 - fixed docker argv, no shell
    repo = env.get("TOOLCHAIN_IMAGE_REPO", "")
    host = repo.split("/", 1)[0]
    if "/" not in repo or not host.endswith(".amazonaws.com"):
        obs.log(log, logging.ERROR, "TOOLCHAIN_IMAGE_REPO must be an ECR repository URI", repo=repo)
        return 2
    if ecr is None:
        from .aws import client
        ecr = client("ecr")
    token = ecr.get_authorization_token()["authorizationData"][0]["authorizationToken"]
    user, _, password = base64.b64decode(token).decode().partition(":")
    run = run or subprocess.run
    r = run(["docker", "login", "--username", user, "--password-stdin", host], input=password, text=True,  # nosec B603 B607
            capture_output=True)
    return 0 if r.returncode == 0 else 1


def main(env=None, build=None, getuid=os.getuid, argv=None, allow_local_path=False) -> int:
    env = os.environ if env is None else env
    argv = sys.argv[1:] if argv is None else argv
    from .obs import setup_logging
    setup_logging(env.get("LOG_LEVEL", "INFO"))
    if argv[:1] == ["ecr-login"]:
        return ecr_login(env)
    try:
        if getuid() == 0:
            raise JobConfigError("refusing to run the fix job as root (the buildspec drops to the sandbox uid)")
        tenant, jid, owner = job_ids(env)
        factory = factory_from_env(env)          # before any store access: no sandbox, no job
    except (JobConfigError, SandboxConfigError) as e:
        obs.log(log, logging.ERROR, "fix-job config error", error=str(e))
        return 2
    if build is None:
        from .bootstrap import build_service as build
    svc = build(env)
    svc.sandbox_factory = factory
    from .clone_credentials import job_scoped_from_env
    jc = job_scoped_from_env(env)                      # the one-secret temporary credentials the dispatcher minted
    if jc is not None: svc.clone_credentials = jc
    svc.forbid_local_path = not allow_local_path       # True only in tests (fixture repos on local disk)
    if env.get("JOB_REGISTRIES") == "public":
        from .registry import MultiRegistry
        svc.registry, svc.registry_url = MultiRegistry(), public_registries()
    result = run_job(svc, tenant, jid, owner, factory, int(env.get("LEASE_SECONDS", str(LEASE_SECONDS))))
    obs.log(log, logging.INFO, "fix-job build finished", job=jid, result=result)
    return 0 if result in ("done", "not_held") else 1


if __name__ == "__main__":
    sys.exit(main())
