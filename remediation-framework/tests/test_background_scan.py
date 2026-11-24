# ruff: noqa: F811
"""Scans run outside the request: start returns 'running' at once, the launcher runs the scan, and the project ends
'done' (with a count) or 'error' (with a person-readable reason). Never stuck 'running'."""
import time
import uuid

import pytest

from remediation import connections as C
from remediation.secrets import MemorySecretStore
from test_ports_wiring_service import W, person as wperson  # noqa: F401
from test_scm_connections import fake_net


def _connect(W):
    W.svc.scm_net = fake_net()
    W.svc.secret_store = MemorySecretStore()
    p = wperson(W)
    c = C.connect(W.svc, p.tenant, "u", p.aid, "github", f"o/r-{uuid.uuid4().hex[:6]}")
    return p, c["id"]


def test_start_returns_running_then_launcher_completes_it(W):
    p, pid = _connect(W)
    launched = []
    W.svc.scan_launcher = lambda t, q: launched.append((t, q))          # a real launcher returns before the work runs
    st = W.svc.start_scan(p.tenant, pid)
    assert st["status"] == "running" and launched == [(str(p.tenant), pid)]
    assert W.svc.scan_state(p.tenant, pid)["status"] == "running"
    assert W.svc.start_scan(p.tenant, pid)["status"] == "running" and len(launched) == 1      # a second click adds no second scan
    done = W.svc.run_scan(p.tenant, pid)
    assert done["status"] == "done" and isinstance(done["count"], int) and "dependencies" in done and "ecosystem" in done
    assert W.svc.scan_state(p.tenant, pid)["status"] == "done"


def test_a_failing_scan_ends_in_error_not_running(W):
    p, pid = _connect(W)
    W.svc.scan_launcher = lambda t, q: None
    W.svc.start_scan(p.tenant, pid)

    def boom(*a, **k): raise RuntimeError("clone failed: secret-detail")
    W.svc._scan = boom
    st = W.svc.run_scan(p.tenant, pid)
    assert st["status"] == "error" and st["code"] == "scan_failed" and "secret-detail" not in st["detail"]
    assert W.svc.scan_state(p.tenant, pid)["status"] == "error"


def test_a_stale_running_state_is_reported_as_timeout(W):
    p, pid = _connect(W)
    W.svc.scan_launcher = lambda t, q: None
    W.svc.start_scan(p.tenant, pid)
    W.svc.SCAN_STALE_SECONDS = -1
    st = W.svc.scan_state(p.tenant, pid)
    assert st["status"] == "error" and st["code"] == "scan_timeout"


def test_launch_failure_is_recorded_as_error(W):
    p, pid = _connect(W)

    def nope(t, q): raise OSError("no")
    W.svc.scan_launcher = nope
    st = W.svc.start_scan(p.tenant, pid)
    assert st["status"] == "error" and st["code"] == "scan_unavailable"


def test_scan_finds_dependency_files_in_subfolders_and_reports_each_location(W):
    import shutil, subprocess
    from remediation.scm.probe import ScmNet
    import httpx
    from conftest import REPOS
    state = {}

    def run(argv, **kw):
        if "clone" in argv:
            dest = argv[-1]; state["dest"] = dest
            shutil.copytree(REPOS / "py-yamlish", dest + "/services/api")          # nothing at the root, a project one folder down
            (__import__("pathlib").Path(dest) / "README.md").write_text("x")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "services/api/requirements.txt\n" if "ls-tree" in argv else "", "")

    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"private": False, "visibility": "public"})))
    W.svc.scm_net = ScmNet(resolver=lambda h: ["140.82.112.3"], http=http, run=run)
    W.svc.secret_store = MemorySecretStore()
    p = wperson(W)
    pid = C.connect(W.svc, p.tenant, "u", p.aid, "github", f"o/m-{uuid.uuid4().hex[:6]}")["id"]
    out, meta = W.svc._scan(p.tenant, pid)
    assert [l["path"] for l in meta["locations"]] == ["services/api"] and meta["dependencies"] > 0
    assert meta["ecosystem"] == meta["locations"][0]["ecosystem"] and isinstance(out, list)
