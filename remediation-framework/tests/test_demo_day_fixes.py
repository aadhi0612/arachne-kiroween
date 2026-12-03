"""repos_affected must answer inside the gateway's 30s."""
import pytest
from remediation.mcp import server


class SlowSvc:
    def __init__(self, seconds_each):
        self.now, self.each, self.scanned = 0.0, seconds_each, []

    def projects(self, tenant): return [{"id": str(i), "repo": f"o/r{i}"} for i in range(5)]

    def find_affected(self, tenant, pid):
        self.now += self.each; self.scanned.append(pid); return []


class P:
    tenant = "t"


@pytest.mark.parametrize("each,done", [(12, 1), (6, 3), (1, 5)])
def test_repos_affected_stops_before_the_gateway_timeout_and_returns_a_cursor(monkeypatch, each, done):
    svc = SlowSvc(each)
    monkeypatch.setattr(server.time, "monotonic", lambda: svc.now)
    out = server._repos_affected(svc, P(), {})
    assert out["projects_scanned"] == done == len(svc.scanned) and svc.now <= 20
    assert bool(out["next_cursor"]) == (done < 5)
    if out["next_cursor"]:                                    # the cursor resumes at the first repository not scanned
        server._repos_affected(svc, P(), {"cursor": out["next_cursor"]})
        assert svc.scanned[done] == str(done)
