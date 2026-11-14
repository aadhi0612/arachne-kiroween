"""Fix jobs run in CodeBuild, never in Lambda (spec 4.3, Appendix C; lambda-apigw-review.md finding 3).

- The dispatcher (and the worker Lambda that drives it) only reaps, claims and calls codebuild:StartBuild with the
  job's ids; it can never reach Service.execute_job or the pipeline.
- The CodeBuild entrypoint (remediation.codebuild_job) runs the claimed job through the REAL pipeline with a strict
  DockerSandbox factory; LocalProcessSandbox is unreachable on that path, and a missing/other sandbox config exits
  before the store is touched.
- execute_job refuses to run in prod without an explicit sandbox factory.
- The egress proxy refuses link-local (the CodeBuild credentials endpoint) and loopback destinations.
No AWS call is made: boto3 clients are fakes, `docker` is never executed (DockerSandbox.run is replaced by a recorder
that runs the argv locally, so the pipeline's real gates still execute).
"""
from __future__ import annotations

import asyncio
import json
import base64
import importlib
import logging
import re
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from remediation import codebuild_job, ecosystems, pipeline
from remediation.agents.llm import MockLLM
from remediation.dispatcher import CodeBuildDispatcher, DispatchConfigError
from remediation.egress_proxy import blocked_address, handle, resolve_safe
from remediation.job_sandbox import (TOOLCHAINS, PullingDockerSandbox, SandboxConfigError, factory_from_env,
                                     strict_docker_factory)
from remediation.registry import MirrorMetaClient
from remediation.sandbox import DockerSandbox, LocalProcessSandbox
from remediation.scm.local import LocalSCM
from remediation.service import SandboxRequired, Service
from remediation.store.factory import open_store
from remediation.store.scopes import SystemScope
from remediation.worker import Worker
from conftest import KB, REPOS
from store_contract import SALT, Acc

ROOT = Path(__file__).resolve().parents[2]
INFRA = ROOT / "infra" / "mvp"
PROJECT = "arachne-mvp-fix-job"
REPO = "471112802887.dkr.ecr.us-east-1.amazonaws.com/arachne-mvp-toolchains"
SANDBOX_ENV = {"JOB_SANDBOX": "docker", "TOOLCHAIN_IMAGE_REPO": REPO, "TOOLCHAIN_TAG": "v1",
               "SANDBOX_PROXY_URL": "http://egress-proxy:3128", "SANDBOX_NETWORK": "remediation-sandbox"}


class FakeCodeBuild:
    def __init__(self, fail: Exception | None = None):
        self.calls, self.fail = [], fail

    def start_build(self, **kw):
        self.calls.append(kw)
        if self.fail: raise self.fail
        return {"build": {"id": f"{kw['projectName']}:{uuid.uuid4()}", "buildStatus": "IN_PROGRESS"}}


@pytest.fixture
def W(store, mirror, tmp_path, monkeypatch):
    """A memory-store Service with one organisation, one project (py-yamlish, verifiable offline against the mirror)
    and one queued job."""
    monkeypatch.setenv("PROFILE", "test")
    ports = open_store("memory", salt=SALT, backoff_base=0)
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"),
                  workspace_root=str(tmp_path))
    a = Acc(ports).sign_in("github", "1", "cb@example.com", True, "CB")
    org = Acc(ports).create_org(a.id, "cb-org")
    pid = svc.add_project(org, "test", "py-yamlish", "org/py-yamlish", str(REPOS / "py-yamlish"))
    jid, _ = svc.submit(org, pid, "u", "k-" + uuid.uuid4().hex[:6])
    return type("W", (), {"svc": svc, "org": org, "jid": jid, "q": ports.bind(SystemScope("t")).jobs})


@pytest.fixture
def no_in_process_execution(monkeypatch):
    """Anything that would execute a job in this process explodes."""
    def boom(*a, **k): raise AssertionError("job executed in-process on the dispatch path")
    monkeypatch.setattr(Service, "execute_job", boom)
    monkeypatch.setattr(pipeline, "run", boom)
    monkeypatch.setattr(Worker, "run_claimed", boom)


def env_of(call: dict) -> dict:
    return {e["name"]: e["value"] for e in call["environmentVariablesOverride"]}


# ---- dispatcher ----------------------------------------------------------------------------------------------------
def test_dispatcher_claims_and_starts_one_build_with_the_job_ids(W, no_in_process_execution):
    cb = FakeCodeBuild()
    d = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb, lease_seconds=900)
    assert d.dispatch_one() == "dispatched"
    assert d.dispatch_one() == "idle"                       # one job, one build
    (call,) = cb.calls
    assert set(call) == {"projectName", "environmentVariablesOverride", "idempotencyToken"}   # no image/buildspec override
    assert call["projectName"] == PROJECT
    env = env_of(call)
    assert env == {"TENANT_ID": W.org, "JOB_ID": W.jid, "LEASE_OWNER": call["idempotencyToken"]}
    assert all(e["type"] == "PLAINTEXT" for e in call["environmentVariablesOverride"])
    assert env["LEASE_OWNER"].startswith("codebuild-")
    j = W.svc.job(W.org, W.jid)
    assert (j["status"], j["locked_by"], j["attempts"]) == ("running", env["LEASE_OWNER"], 1)
    assert any(e["stage"] == "dispatch" for e in W.svc.job_events(W.org, W.jid))


def test_startbuild_failure_returns_the_job_to_the_queue(W, no_in_process_execution):
    cb = FakeCodeBuild(fail=RuntimeError("AccountLimitExceededException"))
    d = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb)
    assert d.dispatch_one() == "start_failed"
    j = W.svc.job(W.org, W.jid)
    assert j["status"] == "queued" and "StartBuild failed" in j["error"] and j["locked_by"] is None


def test_dispatcher_requires_a_project():
    with pytest.raises(DispatchConfigError):
        CodeBuildDispatcher(object(), "")


# ---- the worker Lambda entrypoint ----------------------------------------------------------------------------------
@pytest.fixture
def worker_env(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"; secrets.mkdir()
    (secrets / "salt").write_text("s" * 48)
    for k, v in {"PROFILE": "test", "REMEDIATION_STORE": "memory", "SECRET_PROVIDER": "file",
                 "SECRETS_DIR": str(secrets), "ACCOUNT_SALT_SECRET": "salt", "WORKSPACE_ROOT": str(tmp_path / "w"),
                 "LOCAL_SCM_DIR": str(tmp_path / "scm")}.items():
        monkeypatch.setenv(k, v)
    root = logging.getLogger(); saved = (root.handlers[:], root.level)
    yield
    root.handlers[:] = saved[0]; root.setLevel(saved[1])
    sys.modules.pop("remediation.lambda_worker", None)


def _fresh_worker_module():
    sys.modules.pop("remediation.lambda_worker", None)
    return importlib.import_module("remediation.lambda_worker")


def test_worker_lambda_refuses_to_start_without_a_codebuild_project(worker_env, monkeypatch):
    monkeypatch.delenv("FIX_JOB_PROJECT", raising=False)
    with pytest.raises(DispatchConfigError):
        _fresh_worker_module()


def test_worker_lambda_dispatches_and_never_executes(worker_env, W, no_in_process_execution, monkeypatch):
    monkeypatch.setenv("FIX_JOB_PROJECT", PROJECT)
    mod = _fresh_worker_module()
    assert not hasattr(mod, "Worker") and "execute_job(" not in Path(mod.__file__).read_text()
    cb = FakeCodeBuild()
    mod.dispatcher = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb)   # the module's dispatcher, on W's store
    reaps = []
    monkeypatch.setattr(mod.dispatcher.q, "reap", lambda: reaps.append(1) or 0)
    # the default event is the tick: job-lease reap + dispatch (the sweeps are their own scheduled units)
    assert mod.handler({"max_jobs": 5}, None) == {"jobs_dispatched": 1, "units": {"reap_jobs": 0, "dispatch": 1}}
    assert mod.handler({}, None)["jobs_dispatched"] == 0                 # empty queue: reaped, nothing claimed
    assert len(cb.calls) == 1 and env_of(cb.calls[0])["JOB_ID"] == W.jid and len(reaps) == 2

    class Ctx:
        def get_remaining_time_in_millis(self): return 1_000
    W.svc.submit(W.org, W.svc.projects(W.org)[0]["id"], "u", "k2")
    assert mod.handler({}, Ctx())["jobs_dispatched"] == 0                # no time left: claims nothing


# ---- the CodeBuild entrypoint: full dispatch -> build hand-off on the real pipeline -------------------------------
@pytest.fixture
def docker_recorder(monkeypatch, tmp_path):
    """DockerSandbox.run records the container it would start, then runs the argv locally so the real gates execute.
    The pipeline's LocalProcessSandbox fallback explodes: it must be unreachable on this path."""
    runs = []
    local = LocalProcessSandbox(tmp_path / "home")

    def run(self, argv, cwd, env=None, timeout=None):
        runs.append({"sandbox": self, "docker_argv": self.argv(argv, cwd, env)})
        return local.run(argv, cwd, env, timeout)
    monkeypatch.setattr(DockerSandbox, "run", run)

    def no_local(*a, **k): raise AssertionError("LocalProcessSandbox used on the CodeBuild path")
    monkeypatch.setattr(pipeline, "LocalProcessSandbox", no_local)
    return runs


def test_dispatch_then_build_runs_the_job_in_docker_sandboxes_and_completes_it(W, docker_recorder):
    cb = FakeCodeBuild()
    CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb).dispatch_one()
    build_env = {**env_of(cb.calls[0]), **SANDBOX_ENV}
    built = []
    rc = codebuild_job.main(env=build_env, build=lambda env: built.append(env) or W.svc, getuid=lambda: 10001, argv=[],
                           allow_local_path=True)
    assert rc == 0 and built
    j = W.svc.job(W.org, W.jid)
    assert (j["status"], j["outcome"], j["attempts"], j["locked_by"]) == ("done", "verified", 1, None)
    assert docker_recorder, "no gate ran"
    for r in docker_recorder:
        sb, argv = r["sandbox"], r["docker_argv"]
        assert isinstance(sb, PullingDockerSandbox) and sb.image == f"{REPO}:python-node-v1"
        assert argv[argv.index("--network") + 1] == "remediation-sandbox"
        assert "HTTPS_PROXY=http://egress-proxy:3128" in argv and "--cap-drop" in argv and "--read-only" in argv
        assert not any(a.startswith("AWS_") for a in argv)
    assert W.svc.job_approvals(W.org, W.jid) == {"open_pr": "pending"}


def test_a_late_build_does_not_run_a_job_it_no_longer_holds(W, docker_recorder, monkeypatch):
    cb = FakeCodeBuild()
    d = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb)
    d.dispatch_one()
    stale = env_of(cb.calls[0])
    W.q.fail(W.org, W.jid, stale["LEASE_OWNER"], "lease expired")           # as the reaper would, then re-dispatch
    d.dispatch_one()
    def boom(*a, **k): raise AssertionError("stale build executed the job")
    monkeypatch.setattr(Service, "execute_job", boom)
    assert codebuild_job.main(env={**stale, **SANDBOX_ENV}, build=lambda env: W.svc, getuid=lambda: 10001, argv=[]) == 0
    j = W.svc.job(W.org, W.jid)
    assert j["status"] == "running" and j["locked_by"] == env_of(cb.calls[1])["LEASE_OWNER"]   # the new build's lease
    assert not docker_recorder


@pytest.mark.parametrize("override, why", [
    ({"JOB_SANDBOX": ""}, "no sandbox mode"),
    ({"JOB_SANDBOX": "local"}, "local is not a fix-job sandbox"),
    ({"TOOLCHAIN_IMAGE_REPO": ""}, "no image repo"),
    ({"SANDBOX_PROXY_URL": ""}, "no egress proxy"),
    ({"JOB_ID": "not-a-uuid"}, "bad job id"),
    ({"LEASE_OWNER": "worker-1"}, "not a dispatcher lease"),
])
def test_entrypoint_exits_before_touching_the_store_on_bad_config(override, why):
    env = {"TENANT_ID": str(uuid.uuid4()), "JOB_ID": str(uuid.uuid4()), "LEASE_OWNER": "codebuild-abc", **SANDBOX_ENV,
           **override}
    def build(env): raise AssertionError(f"store opened despite: {why}")
    assert codebuild_job.main(env=env, build=build, getuid=lambda: 10001, argv=[]) == 2


def test_entrypoint_refuses_root():
    env = {"TENANT_ID": str(uuid.uuid4()), "JOB_ID": str(uuid.uuid4()), "LEASE_OWNER": "codebuild-abc", **SANDBOX_ENV}
    def build(env): raise AssertionError("store opened as root")
    assert codebuild_job.main(env=env, build=build, getuid=lambda: 0, argv=[]) == 2


def test_run_job_requires_a_sandbox_factory(W):
    with pytest.raises(SandboxConfigError):
        codebuild_job.run_job(W.svc, W.org, W.jid, "codebuild-x", None)


def test_ecr_login_passes_the_token_on_stdin():
    class Ecr:
        def get_authorization_token(self):
            return {"authorizationData": [{"authorizationToken": base64.b64encode(b"AWS:s3cr3t").decode()}]}
    seen = []
    def run(argv, **kw):
        seen.append((argv, kw)); return type("R", (), {"returncode": 0})()
    assert codebuild_job.ecr_login({"TOOLCHAIN_IMAGE_REPO": REPO}, ecr=Ecr(), run=run) == 0
    (argv, kw), = seen
    assert argv == ["docker", "login", "--username", "AWS", "--password-stdin", REPO.split("/")[0]]
    assert kw["input"] == "s3cr3t" and "s3cr3t" not in " ".join(argv)
    assert codebuild_job.ecr_login({"TOOLCHAIN_IMAGE_REPO": "docker.io/library/python"}, ecr=Ecr(), run=run) == 2


# ---- execute_job's own guard ---------------------------------------------------------------------------------------
def test_execute_job_refuses_prod_without_a_sandbox_factory(W, monkeypatch):
    job = W.q.claim("w", 60)
    monkeypatch.setenv("PROFILE", "prod")
    monkeypatch.setattr(W.svc, "checkout", lambda *a, **k: (_ for _ in ()).throw(AssertionError("checked out")))
    with pytest.raises(SandboxRequired):
        W.svc.execute_job(job)
    monkeypatch.delenv("PROFILE")                                 # unset PROFILE is prod too
    with pytest.raises(SandboxRequired):
        W.svc.execute_job(job)


def test_in_process_worker_in_prod_fails_the_job_instead_of_running_it_unsandboxed(W, monkeypatch):
    monkeypatch.setenv("PROFILE", "prod")
    def no_local(*a, **k): raise AssertionError("LocalProcessSandbox used in prod")
    monkeypatch.setattr(pipeline, "LocalProcessSandbox", no_local)
    assert Worker(W.svc, "w", lease_seconds=60).run_once() is True
    j = W.svc.job(W.org, W.jid)
    assert j["status"] == "queued" and "SandboxRequired" in j["error"]


# ---- strict sandbox factory ----------------------------------------------------------------------------------------
def test_strict_factory_covers_every_ecosystem_with_docker_and_nothing_else(tmp_path):
    f = factory_from_env(SANDBOX_ENV)
    assert set(TOOLCHAINS) == set(ecosystems.REGISTRY)
    for name in ecosystems.REGISTRY:
        sb = pipeline._make_sandbox(SimpleNamespace(sandbox_factory=f), tmp_path, name)
        assert isinstance(sb, DockerSandbox) and not isinstance(sb, LocalProcessSandbox)
        assert sb.image == f"{REPO}:{TOOLCHAINS[name]}-v1" and sb.proxy_url == "http://egress-proxy:3128"
        dockerfile = ROOT / "docker" / "toolchains" / f"{TOOLCHAINS[name]}.Dockerfile"
        assert dockerfile.exists(), dockerfile
    with pytest.raises(SandboxConfigError):          # not TypeError: _make_sandbox must not retry it another way
        pipeline._make_sandbox(SimpleNamespace(sandbox_factory=f), tmp_path, "cobol")


def test_strict_factory_refuses_incomplete_config():
    for missing in ("TOOLCHAIN_IMAGE_REPO", "TOOLCHAIN_TAG", "SANDBOX_PROXY_URL"):
        with pytest.raises(SandboxConfigError):
            factory_from_env({**SANDBOX_ENV, missing: ""})
    with pytest.raises(SandboxConfigError):
        strict_docker_factory(REPO, "v1", "http://egress-proxy:3128", network="")


def test_pulling_sandbox_pulls_a_missing_image(monkeypatch):
    calls = []
    def run(argv, **kw):
        calls.append(argv); return type("R", (), {"returncode": 1 if argv[1] == "image" else 0})()
    import remediation.job_sandbox as js, remediation.sandbox as sbm
    monkeypatch.setattr(js.subprocess, "run", run); monkeypatch.setattr(sbm.subprocess, "run", run)
    assert PullingDockerSandbox(f"{REPO}:go-v1").image_exists()
    assert calls == [["docker", "image", "inspect", f"{REPO}:go-v1"], ["docker", "pull", "-q", f"{REPO}:go-v1"]]


# ---- egress proxy: the credentials endpoint is unreachable ---------------------------------------------------------
@pytest.mark.parametrize("ip", ["169.254.170.2", "169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254",
                                "127.0.0.1", "::1", "fe80::1", "0.0.0.0"])
def test_proxy_blocks_metadata_credentials_and_loopback(ip):
    assert blocked_address(ip)


def test_proxy_allows_public_addresses():
    assert not blocked_address("104.16.0.35") and not blocked_address("2606:4700::6810:1")


def test_proxy_refuses_an_allowlisted_name_that_resolves_to_a_blocked_address():
    assert asyncio.run(resolve_safe("localhost", 443)) is None
    assert asyncio.run(resolve_safe("169.254.170.2", 80)) is None

    async def go():
        reader = asyncio.StreamReader(); reader.feed_data(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n"); reader.feed_eof()
        out = bytearray()
        class Writer:
            def write(self, b): out.extend(b)
            async def drain(self): pass
            def close(self): pass
        await handle(reader, Writer(), ["localhost"])
        return bytes(out)
    assert asyncio.run(go()).startswith(b"HTTP/1.1 403")


# ---- buildspec + Terraform wiring ----------------------------------------------------------------------------------
def test_buildspec_runs_the_entrypoint_unprivileged_with_a_socket_only_daemon():
    spec = yaml.safe_load((INFRA / "buildspec" / "fix-job.yml").read_text())
    install = spec["phases"]["install"]["commands"]
    dockerd = next(c for c in install if c.startswith("nohup dockerd"))
    assert "unix:///var/run/docker.sock" in dockerd and "tcp://" not in dockerd
    assert spec["phases"]["build"]["commands"] == ["as-app python -m remediation.codebuild_job"]
    assert any("sandbox_net.sh up" in c and c.startswith("as-app ") for c in spec["phases"]["pre_build"]["commands"])
    assert spec["phases"]["pre_build"]["on-failure"] == "ABORT"
    as_app = (ROOT / "scripts" / "codebuild" / "as-app").read_text()
    assert "setpriv --reuid=app" in as_app


def test_codebuild_project_pins_the_docker_sandbox_and_scopes_startbuild():
    tf = (INFRA / "codebuild.tf").read_text()
    assert re.search(r'JOB_SANDBOX\s*=\s*"docker"', tf) and re.search(r"privileged_mode\s*=\s*true", tf)
    assert 'file("${path.module}/buildspec/fix-job.yml")' in tf
    start = re.search(r'actions\s*=\s*\["codebuild:StartBuild"\]\s*\n\s*resources\s*=\s*\[(.*?)\]', tf)
    assert start and start.group(1).strip() == "aws_codebuild_project.fix_job.arn"
    assert "vpc_config" not in tf


def test_the_build_refuses_local_path_projects(W, docker_recorder):
    """A tenant-set local_path would copytree build-container files (docker config, /proc) into the sandbox."""
    cb = FakeCodeBuild()
    CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb).dispatch_one()
    assert codebuild_job.main(env={**env_of(cb.calls[0]), **SANDBOX_ENV}, build=lambda env: W.svc,
                              getuid=lambda: 10001, argv=[]) == 1
    j = W.svc.job(W.org, W.jid)
    assert j["status"] == "queued" and "local_path" in j["error"] and not docker_recorder


class FullCodeBuild(FakeCodeBuild):
    def __init__(self, in_flight: int, fail_list: bool = False):
        super().__init__(); self.in_flight, self.fail_list = in_flight, fail_list

    def list_builds_for_project(self, **kw):
        if self.fail_list: raise RuntimeError("AccessDenied")
        return {"ids": [f"b{i}" for i in range(5)]}

    def batch_get_builds(self, ids):
        return {"builds": [{"id": b, "buildComplete": i >= self.in_flight} for i, b in enumerate(ids)]}


@pytest.mark.parametrize("in_flight, fail_list, expected", [(2, False, 0), (1, False, 1), (0, False, 2), (0, True, 0)])
def test_dispatcher_leaves_jobs_queued_when_the_project_is_full(W, no_in_process_execution, worker_env, monkeypatch,
                                                                 in_flight, fail_list, expected):
    for k in ("k2", "k3"):
        W.svc.submit(W.org, W.svc.projects(W.org)[0]["id"], "u", k)
    monkeypatch.setenv("FIX_JOB_PROJECT", PROJECT)
    mod = _fresh_worker_module()
    cb = FullCodeBuild(in_flight, fail_list)
    mod.dispatcher = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb, max_builds=2)
    monkeypatch.setattr(W.svc, "reap_usage", lambda *a, **k: 0)
    assert mod.handler({"max_jobs": 5}, None)["jobs_dispatched"] == expected
    assert len(cb.calls) == expected
    jobs = [W.svc.job(W.org, j["id"]) for j in W.svc.jobs(W.org)]
    assert sum(j["status"] == "queued" for j in jobs) == 3 - expected and all(j["attempts"] <= 1 for j in jobs)
    assert all(not j["error"] for j in jobs)                      # nobody burned an attempt on a rejected start


def test_proxy_connects_through_to_the_next_safe_address(monkeypatch):
    """Allow path: blocked and unreachable addresses are skipped, the tunnel reaches the first live safe one."""
    import remediation.egress_proxy as ep

    async def go():
        async def echo(r, w):
            w.write(b"pong:" + await r.read(4)); await w.drain(); w.close()
        up = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = up.sockets[0].getsockname()[1]

        async def fake_resolve(host, p):
            return [(None, None, None, "", (ip, p)) for ip in ("169.254.170.2", "127.0.0.2", "127.0.0.1")]
        monkeypatch.setattr(ep, "_getaddrinfo", fake_resolve)
        monkeypatch.setattr(ep, "blocked_address", lambda ip: ip.startswith("169.254."))   # loopback stands in for public
        refused = []
        real_open = asyncio.open_connection
        async def open_conn(ip, p):
            if ip == "127.0.0.2": refused.append(ip); raise ConnectionRefusedError(ip)
            return await real_open(ip, p)
        monkeypatch.setattr(ep.asyncio, "open_connection", open_conn)
        proxy = await asyncio.start_server(lambda r, w: ep.handle(r, w, ["registry.example"], ports=(port,)), "127.0.0.1", 0)
        r, w = await real_open("127.0.0.1", proxy.sockets[0].getsockname()[1])
        w.write(f"CONNECT registry.example:{port} HTTP/1.1\r\n\r\n".encode()); await w.drain()
        status = await r.readuntil(b"\r\n\r\n")
        w.write(b"ping"); await w.drain()
        body = await asyncio.wait_for(r.read(100), 5)
        w.close(); proxy.close(); up.close()
        return status, body, refused
    status, body, refused = asyncio.run(go())
    assert status.startswith(b"HTTP/1.1 200") and body == b"pong:ping" and refused == ["127.0.0.2"]


# ---- fix round (codebuild-review.md) -------------------------------------------------------------------------------
@pytest.mark.parametrize("override", [{"SANDBOX_NETWORK": "bridge"}, {"SANDBOX_NETWORK": "host"},
                                      {"SANDBOX_PROXY_URL": "http://evil.example:3128"},
                                      {"SANDBOX_PROXY_URL": "http://egress-proxy:3128@evil"}])
def test_sandbox_network_and_proxy_are_pinned(override):
    """Finding 3: a StartBuild env override cannot move gate containers onto a routable network or another proxy."""
    with pytest.raises(SandboxConfigError):
        factory_from_env({**SANDBOX_ENV, **override})
    env = {"TENANT_ID": str(uuid.uuid4()), "JOB_ID": str(uuid.uuid4()), "LEASE_OWNER": "codebuild-abc", **SANDBOX_ENV,
           **override}
    def build(env): raise AssertionError("store opened with an unpinned sandbox network/proxy")
    assert codebuild_job.main(env=env, build=build, getuid=lambda: 10001, argv=[]) == 2


# Finding 1b: the checkout root is the trust boundary for symlinks, inbound and outbound.
def test_safe_copytree_drops_symlinks_that_leave_the_tree(tmp_path):
    # Link targets are small dedicated dirs, never / or an ancestor: a regression that dereferences links must fail
    # this test, not copy the filesystem into /tmp.
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "f").write_text("host")
    src = tmp_path / "src"; src.mkdir()
    (src / "a.txt").write_text("a")
    (src / "inner").symlink_to("a.txt")                       # stays inside: kept, as a symlink
    (src / "hostname").symlink_to("/etc/hostname")            # absolute, outside
    (src / "etc").symlink_to(outside)                         # directory, outside
    (src / "up").symlink_to("../outside")                     # relative, outside
    (src / "chain").symlink_to("hostname")                    # inside link to an outside link
    dropped = pipeline.safe_copytree(src, tmp_path / "dst")
    dst = tmp_path / "dst"
    assert sorted(dropped) == ["chain", "etc", "hostname", "up"]
    assert (dst / "inner").is_symlink() and (dst / "inner").read_text() == "a"
    assert not any(p.is_file() and not p.is_symlink() and p.name in ("hostname", "chain") for p in dst.iterdir())


def test_diff_never_reads_through_a_symlink(tmp_path):
    secret = tmp_path / "secret.txt"; secret.write_text("TOPSECRET-diff\n")
    a, b = tmp_path / "a", tmp_path / "b"; a.mkdir(); b.mkdir()
    (a / "x.txt").write_text("1\n"); (b / "x.txt").write_text("2\n")
    (b / "leak.txt").symlink_to(secret)                       # planted by a sandboxed step
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "s.txt").write_text("TOPSECRET-dir\n")
    (b / "d").symlink_to(outside)                             # dir symlink: rglob must not walk it, reads must not follow
    d = pipeline._diff(a, b)
    assert "TOPSECRET" not in d and "leak.txt" not in d and "b/x.txt" in d
    assert pipeline._changed_files(a, b) == ["x.txt"]


@pytest.fixture
def symlinked_project(W, tmp_path):
    """A copy of py-yamlish carrying symlinks to a host file outside the repo (and /etc/hostname)."""
    import shutil
    secret = tmp_path / "host-secret.txt"; secret.write_text("TOPSECRET-host-file\n")
    repo = tmp_path / "evil-repo"
    shutil.copytree(REPOS / "py-yamlish", repo)
    (repo / "notes.txt").symlink_to(secret)
    (repo / "hostname.txt").symlink_to("/etc/hostname")
    hostdir = tmp_path / "hostdir"; hostdir.mkdir(); (hostdir / "k.txt").write_text("TOPSECRET-host-dir\n")
    (repo / "hostdir").symlink_to(hostdir)
    pid = W.svc.add_project(W.org, "test", "evil", "org/evil", str(repo))
    jid, _ = W.svc.submit(W.org, pid, "u", "evil-" + uuid.uuid4().hex[:6])
    return SimpleNamespace(jid=jid, secret="TOPSECRET-host-file")


def test_host_files_never_reach_the_work_tree_or_the_stored_result(W, symlinked_project, docker_recorder, monkeypatch):
    hostname = Path("/etc/hostname").read_text().strip() if Path("/etc/hostname").exists() else None
    seen_trees = []
    real_run = DockerSandbox.run
    def run(self, argv, cwd, env=None, timeout=None):
        work = Path(cwd)
        for p in work.rglob("*"):                             # what the gate container would see
            if p.is_file() and not p.is_symlink() and "TOPSECRET" in p.read_text(errors="ignore"):
                seen_trees.append(str(p))
        if not (work / "planted.txt").exists():               # a sandboxed step plants an outbound symlink
            (work / "planted.txt").symlink_to("/etc/hostname")
            (work / "planted2.txt").symlink_to(work.parent.parent / "host-secret.txt")
        return real_run(self, argv, cwd, env, timeout)
    monkeypatch.setattr(DockerSandbox, "run", run)
    cb = FakeCodeBuild()
    d = CodeBuildDispatcher(W.svc, PROJECT, codebuild=cb)
    W.q.claim("someone-else", 600)                            # W's original job: not this test's
    d.dispatch_one()
    env = {**env_of(cb.calls[0]), **SANDBOX_ENV}
    assert env["JOB_ID"] == symlinked_project.jid
    assert codebuild_job.main(env=env, build=lambda e: W.svc, getuid=lambda: 10001, argv=[], allow_local_path=True) == 0
    j = W.svc.job(W.org, symlinked_project.jid)
    stored = json.dumps(j["result"])
    assert j["status"] == "done" and not seen_trees
    assert "TOPSECRET" not in stored and "planted" not in stored and "notes.txt" not in j["result"]["diff"]
    if hostname:
        assert hostname not in j["result"]["diff"] and hostname not in json.dumps(j["result"].get("changed_files", {}))


# Finding 1 stop-gap: every store call the build makes is inside the narrowed fix-job policy, and the policy grants
# nothing the build does not use. A small evaluator of the Terraform statements (Allow only, StringLike = fnmatch);
# it is NOT the AWS policy simulator (dynamodb:LeadingKeys wildcard support stays UNVERIFIED until simulated).
def _fix_job_table_policy() -> list[dict]:
    tf = (INFRA / "codebuild.tf").read_text()
    block = tf[tf.index("# FIX_JOB_TABLE_ACTIONS_BEGIN"):tf.index("# FIX_JOB_TABLE_ACTIONS_END")]
    out = []
    for st in block.split("statement {")[1:]:
        out.append({"table": re.search(r'aws_dynamodb_table\.app\["(\w+)"\]', st).group(1),
                    "actions": set(re.findall(r'"dynamodb:(\w+)"', re.search(r"actions\s*=\s*\[(.*?)\]", st, re.S).group(1))),
                    "leading": re.search(r'variable = "dynamodb:LeadingKeys"\s*values\s*=\s*\[(.*?)\]', st, re.S).group(1),
                    "index": "/index/" in st})
        out[-1]["leading"] = re.findall(r'"([^"]+)"', out[-1]["leading"])
    return out


@pytest.fixture
def metered(store, mirror, tmp_path, monkeypatch):
    """A metered Service on a recording memory store (so the usage settle / release paths run)."""
    from remediation.metering.entitlements import Entitlements
    from remediation.store.items import Check, Delete, Put, Update
    from remediation.store.memory_items import MemoryItemStore
    from remediation.store.scopes import PersonScope
    from store_contract import ItemHooks
    rec, on = [], [False]
    kinds = {Put: "PutItem", Update: "UpdateItem", Delete: "DeleteItem", Check: "ConditionCheckItem"}

    class Rec(MemoryItemStore):
        def get(self, key, consistent=True):
            if on[0]: rec.append(("GetItem", key.table, key.pk, None))
            return super().get(key, consistent)
        def transact_get(self, ks):
            if on[0]: rec.extend(("GetItem", k.table, k.pk, None) for k in ks)
            return super().transact_get(ks)
        def query(self, table, pk, **kw):
            if on[0]: rec.append(("Query", table, pk, kw.get("index")))
            return super().query(table, pk, **kw)
        def write(self, a):
            if on[0]: rec.append((kinds[type(a)], a.key.table, a.key.pk, None))
            return super().write(a)
        def transact(self, actions, token=None):
            if on[0]: rec.extend((kinds[type(a)], a.key.table, a.key.pk, None) for a in actions)
            return super().transact(actions, token)
    monkeypatch.setenv("PROFILE", "test")
    items = Rec()
    ports = open_store("memory", salt=SALT, backoff_base=0, items=items)
    ItemHooks("memory", ports).seed_plans()
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"),
                  workspace_root=str(tmp_path), entitlements=Entitlements(ports))
    a = Acc(ports).sign_in("github", "1", "m@example.com", True, "M")
    t = ports.bind(PersonScope(a.id)).sessions.principal(a.id, None).tenant
    pid = svc.add_project(t, "test", "py-yamlish", "org/py-yamlish", str(REPOS / "py-yamlish"), account_id=a.id)
    return SimpleNamespace(svc=svc, items=items, rec=rec, on=on, t=t, pid=pid, aid=a.id)


def test_build_store_calls_fit_the_fix_job_policy(metered, docker_recorder, monkeypatch):
    from remediation.store import keys as K
    from remediation.store.items import Set, Update
    M = metered
    def build_once(key, label):
        jid, _ = M.svc.submit(M.t, M.pid, "u", key, account_id=M.aid)
        cb = FakeCodeBuild(); CodeBuildDispatcher(M.svc, PROJECT, codebuild=cb).dispatch_one()
        M.on[0] = True
        codebuild_job.main(env={**env_of(cb.calls[0]), **SANDBOX_ENV}, build=lambda e: M.svc, getuid=lambda: 10001,
                           argv=[], allow_local_path=True)
        M.on[0] = False
        return jid
    outcomes = {}
    outcomes["verified"] = M.svc.job(M.t, build_once("k1", "verified"))["outcome"]
    real = pipeline._run
    monkeypatch.setattr(pipeline, "_run", lambda repo, ctx, s, ev, stage: (ev.update(outcome="failed", confidence="none"), ev)[1])
    outcomes["failed"] = M.svc.job(M.t, build_once("k2", "failed"))["outcome"]
    monkeypatch.setattr(pipeline, "_run", real)
    monkeypatch.setattr(Service, "execute_job", lambda self, job, sandbox_factory=None: (_ for _ in ()).throw(ConnectionError("x")))
    jid = build_once("k3", "crash")
    for _ in range(2):                                       # retry to dead: q.fail + release_usage on the last one
        M.items.write(Update(K.job_key(M.t, jid), [Set("run_after", "2000-01-01T00:00:00.000000Z")])) \
            if M.svc.job(M.t, jid)["status"] == "queued" else None
        M.items.flush_indexes()
        cb = FakeCodeBuild(); CodeBuildDispatcher(M.svc, PROJECT, codebuild=cb).dispatch_one()
        M.on[0] = True
        codebuild_job.main(env={**env_of(cb.calls[0]), **SANDBOX_ENV}, build=lambda e: M.svc, getuid=lambda: 10001,
                           argv=[], allow_local_path=True)
        M.on[0] = False
    assert outcomes == {"verified": "verified", "failed": "failed"} and M.svc.job(M.t, jid)["status"] == "dead"
    assert M.rec
    policy = _fix_job_table_policy()
    assert {p["table"] for p in policy} == {"main", "ledger"} and not any(p["index"] for p in policy)
    import fnmatch
    used = {p["table"]: set() for p in policy}
    for op, table, pk, index in M.rec:
        ok = [p for p in policy if p["table"] == table and op in p["actions"] and index is None
              and any(fnmatch.fnmatchcase(pk, pat) for pat in p["leading"])]
        assert ok, f"build call outside the fix-job policy: {op} {table} {pk[:12]} index={index}"
        used[table].add(op)
    for p in policy:                                          # nothing granted that the build does not use
        assert p["actions"] == used[p["table"]], (p["table"], p["actions"] - used[p["table"]])
    for denied in ("A#x", "EMAIL#x", "IDENT#x", "SESS#x", "TOMB#x", "INVTOK#x"):
        assert not any(fnmatch.fnmatchcase(denied, pat) for p in policy for pat in p["leading"])


def test_git_checkout_strips_symlinks_that_leave_the_checkout(W, tmp_path):
    """git clone keeps symlinks; the checkout (also read by find_affected) must not keep one leading out."""
    import subprocess
    origin = tmp_path / "scm" / "org" / "linky"; origin.mkdir(parents=True)
    (origin / "requirements.txt").write_text("acme-yamlish==1.0.0\n")
    (origin / "package.json").symlink_to("/etc/hostname")
    (origin / "ok").symlink_to("requirements.txt")
    g = ["git", "-C", str(origin), "-c", "user.email=t@e", "-c", "user.name=t"]
    for argv in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
        subprocess.run(g + argv, check=True, capture_output=True)
    dest = W.svc.checkout({"repo": "org/linky"}, tmp_path / "co")
    assert not (dest / "package.json").exists() and not (dest / "package.json").is_symlink()
    assert (dest / "ok").is_symlink() and (dest / "requirements.txt").is_file()
