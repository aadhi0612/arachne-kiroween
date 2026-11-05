import base64, json, time, httpx, pytest
from remediation.scm.github import GitHubAdapter, GitHubError
from remediation.scm.guard import GitHubGuard


def adapter(handler, **kw):
    sleeps = []
    a = GitHubAdapter(lambda: "tok-orchestrator", GitHubGuard("o/r", dry_run=False), client=httpx.Client(transport=httpx.MockTransport(handler)), sleep=sleeps.append, **kw)
    return a, sleeps


def test_conditional_request_uses_etag_and_serves_304_from_cache():
    calls = []
    def h(req):
        calls.append(req.headers.get("if-none-match"))
        return httpx.Response(304) if req.headers.get("if-none-match") == '"e1"' else httpx.Response(200, json={"default_branch": "main"}, headers={"etag": '"e1"'})
    a, _ = adapter(h)
    assert a.get_repo("o/r") == a.get_repo("o/r") == {"default_branch": "main"}
    assert calls == [None, '"e1"']


def test_primary_rate_limit_waits_until_reset_then_retries():
    n = {"i": 0}
    def h(req):
        n["i"] += 1
        if n["i"] == 1: return httpx.Response(403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(time.time()) + 3)}, text="rate limit")
        return httpx.Response(200, json={"ok": 1})
    a, sleeps = adapter(h)
    assert a.request("GET", "/repos/o/r") == {"ok": 1} and 2 <= sleeps[0] <= 6


def test_retry_after_and_secondary_limit_and_5xx():
    seq = [httpx.Response(429, headers={"retry-after": "7"}), httpx.Response(502), httpx.Response(403, text="You have exceeded a secondary rate limit"), httpx.Response(200, json={"v": 1})]
    a, sleeps = adapter(lambda r: seq.pop(0))
    assert a.request("GET", "/repos/o/r") == {"v": 1} and sleeps[0] == 7 and len(sleeps) == 3


def test_gives_up_when_wait_is_unreasonable():
    a, _ = adapter(lambda r: httpx.Response(429, headers={"retry-after": "3600"}), max_wait=60)
    with pytest.raises(GitHubError): a.request("GET", "/repos/o/r")


def test_permission_403_is_not_retried():
    a, sleeps = adapter(lambda r: httpx.Response(403, text="Resource not accessible"))
    with pytest.raises(GitHubError): a.request("GET", "/repos/o/r")
    assert sleeps == []


def test_push_and_pr_are_idempotent_and_use_orchestrator_token_only():
    state = {"prs": [], "refs": 0, "puts": []}
    def h(req):
        assert req.headers["authorization"] == "Bearer tok-orchestrator"
        p, m = req.url.path, req.method
        if m == "POST" and p.endswith("/git/refs"):
            state["refs"] += 1; return httpx.Response(422 if state["refs"] > 1 else 201, json={})
        if m == "GET" and "/contents/" in p: return httpx.Response(404, json={})
        if m == "PUT": state["puts"].append((p, json.loads(req.content))); return httpx.Response(201, json={})
        if m == "GET" and p.endswith("/pulls"): return httpx.Response(200, json=[{"number": 5, "html_url": "u"}] if state["prs"] else [])
        if m == "POST" and p.endswith("/pulls"): state["prs"].append(1); return httpx.Response(201, json={"number": 5, "html_url": "u"})
    a, _ = adapter(h)
    for _ in range(2):
        a.push_branch("o/r", "remediation/abcdef12-case", {"requirements.txt": "x==2\n"}, "sha", "msg")
    p1 = a.open_pull_request("o/r", "remediation/abcdef12-case", "main", "t", "b"); p2 = a.open_pull_request("o/r", "remediation/abcdef12-case", "main", "t", "b")
    assert (p1.created, p2.created, len(state["prs"])) == (True, False, 1)
    assert base64.b64decode(state["puts"][0][1]["content"]) == b"x==2\n"
