# ruff: noqa: F811
"""Scans run outside the request: start returns 'running' at once, the launcher runs the scan, and the project ends
'done' (with a count) or 'error' (with a person-readable reason). Never stuck 'running'."""
import time
import uuid

import pytest

from remediation import connections as C
from remediation.secrets import MemorySecretStore
from test_ports_wiring_service import W, person as wperson  # noqa: F401
from test_metering_flow import w  # noqa: F401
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


# ---- fix jobs inside a subfolder (monorepo)
def test_clean_subpath_accepts_folders_and_refuses_escapes():
    from remediation.service import clean_subpath as c
    assert c("") == "" and c(None) == "" and c(".") == "" and c("services/api") == "services/api" and c("./a/b/") == "a/b"
    for bad in ("../x", "a/../b", "/etc", "a//b", ".git/x", "a/.git", "a\\b", "a/*", "x" * 90, "a/b/c/d/e/f/g", 5):
        with pytest.raises(ValueError):
            c(bad)


def test_relocate_evidence_prefixes_every_path():
    from remediation.service import relocate_evidence
    ev = {"changed_files": {"requirements.txt": "x"}, "first_party_files_changed": ["requirements.txt"],
          "generated_tests": [{"path": "tests/test_smoke.py"}],
          "diff": "diff --git a/requirements.txt b/requirements.txt\n--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1 @@\n-a==1\n+a==2\n"}
    out = relocate_evidence(ev, "services/api")
    assert list(out["changed_files"]) == ["services/api/requirements.txt"] and out["generated_tests"][0]["path"] == "services/api/tests/test_smoke.py"
    assert "diff --git a/services/api/requirements.txt b/services/api/requirements.txt" in out["diff"]
    assert "--- a/services/api/requirements.txt" in out["diff"] and "+++ b/services/api/requirements.txt" in out["diff"] and "-a==1" in out["diff"]
    assert relocate_evidence({"diff": "x"}, "")["diff"] == "x"


def test_fix_job_runs_inside_the_folder_and_reports_real_repo_paths(W, tmp_path):
    import shutil
    from conftest import REPOS
    from test_ports_wiring_service import drain
    mono = tmp_path / "mono"
    shutil.copytree(REPOS / "py-yamlish", mono / "services" / "api")
    (mono / "README.md").write_text("monorepo")
    p = wperson(W)
    pid = W.svc.add_project(p.tenant, "t", "mono", f"org/mono-{uuid.uuid4().hex[:6]}", str(mono), account_id=p.aid)
    root = drain(W, p.tenant, W.svc.submit(p.tenant, pid, "u", uuid.uuid4().hex, account_id=p.aid)[0])
    assert root["result"]["outcome"] != "verified"                         # nothing at the repository root to fix
    jid = W.svc.submit(p.tenant, pid, "u", uuid.uuid4().hex, account_id=p.aid, path="services/api")[0]
    done = drain(W, p.tenant, jid)
    ev = done["result"]
    assert ev["outcome"] == "verified", ev.get("error") or ev["outcome"]
    assert ev["path"] == "services/api" and all(k.startswith("services/api/") for k in ev["changed_files"])
    assert "a/services/api/" in ev["diff"] and "b/services/api/" in ev["diff"]
    bad = drain(W, p.tenant, W.svc.submit(p.tenant, pid, "u", uuid.uuid4().hex, account_id=p.aid, path="nope/here")[0])
    assert bad["result"]["outcome"] == "failed" and "does not exist" in bad["result"]["error"]
    with pytest.raises(ValueError):
        W.svc.submit(p.tenant, pid, "u", uuid.uuid4().hex, account_id=p.aid, path="../etc")


def test_api_jobs_accepts_a_path_and_refuses_a_bad_one(w):
    from test_metering_flow import person as aperson, project as aproject
    a = aperson(w)
    pid = aproject(a)
    bad = a.c.post("/api/jobs", json={"project_id": pid, "idempotency_key": uuid.uuid4().hex, "path": "../../etc"})
    assert bad.status_code == 422 and "folder inside the repository" in bad.text
    ok = a.c.post("/api/jobs", json={"project_id": pid, "idempotency_key": uuid.uuid4().hex, "path": "services/api"})
    assert ok.status_code == 202 and ok.json()["job_id"]


# ---- versions the matcher has to tolerate (a scan must never die on one odd version)
def test_semver_accepts_short_and_four_part_versions_and_still_refuses_garbage():
    from remediation.versions import SemVer
    assert SemVer("13.0") < SemVer("13.0.1") and SemVer("13.0") == SemVer("13.0.0") and SemVer("2") < SemVer("2.1.0")
    assert SemVer("1.2.3.4") >= SemVer("1.2.3") and SemVer("v1.0.0-rc.1") < SemVer("1.0.0")
    for bad in ("", "abc", "1.x", "1..2"):
        with pytest.raises(ValueError):
            SemVer(bad)


def test_scan_skips_an_unreadable_version_and_finishes(W):
    from conftest import REPOS
    p = wperson(W)
    pid = W.svc.add_project(p.tenant, "t", "pv", f"org/pv-{uuid.uuid4().hex[:6]}", str(REPOS / "py-yamlish"), account_id=p.aid)
    real = W.svc.vulns

    class Boom:
        def __getattr__(self, n): return getattr(real, n)
        def lookup(self, *a, **k): raise ValueError("invalid semver: 'x'")
    W.svc.vulns = Boom()
    try:
        out, meta = W.svc._scan(p.tenant, pid)
    finally:
        W.svc.vulns = real
    assert out == [] and meta["skipped"] == meta["dependencies"] > 0


# ---- the Markdown report
def _scan_state():
    return {"status": "done", "count": 3, "dependencies": 5, "skipped": 0, "locations": [
        {"path": ".", "ecosystem": "pip", "dependencies": 2, "findings": 2, "keys": ["mako|1.4.1|GHSA-1", "mako|1.4.1|GHSA-2"]},
        {"path": "services/web", "ecosystem": "npm", "dependencies": 3, "findings": 1, "keys": ["lodash|4.17.0|GHSA-3"]},
        {"path": "tools", "ecosystem": "npm", "dependencies": 0, "findings": 0, "keys": []}]}


def test_report_lists_each_folder_with_commands_and_escapes_untrusted_text():
    from remediation import report
    fs = [{"package": "mako", "version": "1.4.1", "advisory": "GHSA-1", "severity": "HIGH", "kev": True, "fixed_versions": ["1.4.2"],
           "summary": "bad | pipe `tick` <script>alert(1)</script>\nnewline"},
          {"package": "mako", "version": "1.4.1", "advisory": "GHSA-2", "severity": "LOW", "kev": False, "fixed_versions": ["1.4.3", "1.4.2"], "summary": "x"},
          {"package": "lodash", "version": "4.17.0", "advisory": "GHSA-3", "severity": "CRITICAL", "kev": False, "fixed_versions": ["4.17.21"], "summary": "y"}]
    md = report.build("My App", "o/app", _scan_state(), fs)
    assert md.startswith("# Vulnerability remediation report: My App") and "## repository root" in md and "## services/web" in md
    assert "## tools" not in md                                                    # nothing found there
    assert '**1.4.3**' in md and "pip install \"mako==1.4.3\"" in md and "npm install lodash@4.17.21" in md   # the highest fix clears both advisories
    assert "<script>" not in md and "\\|" in md and "\n\n" in md and "newline" in md and "`tick`" not in md
    assert "**1** of these are in CISA" in md and "This report did not change any code" in md
    assert report.build("A", "o/a", {"status": "done", "locations": [], "count": 0}, []).count("No vulnerable dependencies") == 1


def test_scan_report_needs_a_finished_scan_and_api_serves_markdown(W):
    p = wperson(W)
    pid = W.svc.add_project(p.tenant, "t", "rep", f"org/rep-{uuid.uuid4().hex[:6]}", None, account_id=p.aid)
    with pytest.raises(ValueError):
        W.svc.scan_report(p.tenant, pid)
