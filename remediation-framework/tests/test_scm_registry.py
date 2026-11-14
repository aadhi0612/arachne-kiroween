"""scm/registry.py + scm/probe.py: repository references for every provider, SSRF-safe host checks, anonymous
visibility detection. No real network: DNS answers, HTTP and git are injected."""
import subprocess

import httpx
import pytest

from remediation.scm import registry as R
from remediation.scm.probe import PRIVATE, PUBLIC, UNKNOWN, ScmNet, git_argv, git_env
from remediation.scm.registry import InvalidRepo, check_host, check_hostname, from_params, parse

PUBLIC_DNS = lambda host: ["140.82.112.3"]          # noqa: E731


# ---- parsing / normalisation, every provider
@pytest.mark.parametrize("provider,text,host,key,repo_id,clone", [
    ("github", "Octo/Hello-World", None, "octo/hello-world", "Octo/Hello-World", "https://github.com/Octo/Hello-World.git"),
    ("github", "https://github.com/octo/hello.git", None, "octo/hello", "octo/hello", "https://github.com/octo/hello.git"),
    ("github", "https://github.com/octo/hello/tree/main/src", None, "octo/hello", "octo/hello", None),
    ("github", "https://www.github.com/octo/hello", None, "octo/hello", "octo/hello", None),
    ("gitlab", "group/sub/proj", None, "gitlab.com/group/sub/proj", "group/sub/proj", "https://gitlab.com/group/sub/proj.git"),
    ("gitlab", "https://gitlab.com/group/proj/-/tree/main", None, "gitlab.com/group/proj", "group/proj", None),
    ("bitbucket", "ws/repo", None, "bitbucket.org/ws/repo", "ws/repo", "https://bitbucket.org/ws/repo.git"),
    ("bitbucket", "https://bitbucket.org/ws/repo/src/main/", None, "bitbucket.org/ws/repo", "ws/repo", None),
    ("azure", "org/My Project/repo", None, "dev.azure.com/org/my project/repo", "org/My Project/repo",
     "https://dev.azure.com/org/My%20Project/_git/repo"),
    ("azure", "https://dev.azure.com/org/proj/_git/repo", None, "dev.azure.com/org/proj/repo", "org/proj/repo", None),
    ("git", "https://git.example.org/team/repo.git", None, "git.example.org/team/repo", "team/repo",
     "https://git.example.org/team/repo.git"),
    ("git", "https://code.example.com:443/a/b/c", None, "code.example.com/a/b/c", "a/b/c", None),
])
def test_parse_normalises_names_and_urls(provider, text, host, key, repo_id, clone):
    ref = parse(provider, text, host)
    assert ref.key == key and ref.repo_id == repo_id
    if clone: assert ref.clone_url == clone
    assert from_params(ref.to_params()) == ref        # stored blocks round-trip through the same checks


def test_self_hosted_gitlab_needs_the_operator_allowlist():
    with pytest.raises(InvalidRepo, match="SCM_GITLAB_HOSTS"):
        parse("gitlab", "g/p", host="gitlab.example.org", env={})
    ref = parse("gitlab", "g/p", host="gitlab.example.org", env={"SCM_GITLAB_HOSTS": "gitlab.example.org"})
    assert ref.key == "gitlab.example.org/g/p" and ref.clone_url == "https://gitlab.example.org/g/p.git"
    with pytest.raises(InvalidRepo, match="does not match"):
        parse("gitlab", "https://gitlab.com/g/p", host="gitlab.example.org", env={"SCM_GITLAB_HOSTS": "gitlab.example.org"})


@pytest.mark.parametrize("provider,text", [
    ("github", "only-one-part"), ("github", "a/b/c"), ("github", "a/b c"), ("github", "../etc/passwd"),
    ("github", "a/.."), ("github", "a//b"), ("github", "https://gitlab.com/a/b"), ("github", "git@github.com:a/b.git"),
    ("github", "http://github.com/a/b"), ("github", "ssh://git@github.com/a/b"), ("github", "file:///etc/passwd"),
    ("github", "https://user:pw@github.com/a/b"), ("github", "https://tok@github.com/a/b"),
    ("github", "https://github.com/a/b?x=1"), ("github", "https://github.com/a/b#frag"),
    ("github", "https://github.com:8443/a/b"), ("github", "a/b\nX-Evil: 1"), ("github", "a/b%00"),
    ("bitbucket", "ws"), ("azure", "org/proj"), ("azure", "https://org.visualstudio.com/proj/_git/repo"),
    ("azure", "https://dev.azure.com/org/proj/repo"), ("gitlab", "proj"), ("gitlab", "https://evil.com/g/p"),
    ("git", "team/repo"), ("git", "http://git.example.org/a"), ("git", "https://github.com/a/b"),
    ("git", "https://gitlab.com/a/b"), ("git", "https://git.example.org/a b"), ("nope", "a/b"), ("github", ""),
])
def test_parse_refuses_bad_shapes(provider, text):
    with pytest.raises(InvalidRepo):
        parse(provider, text)


# ---- SSRF: host names and addresses
@pytest.mark.parametrize("url", [
    "https://localhost/a/b", "https://LOCALHOST./a/b", "https://foo.localhost/a/b", "https://127.0.0.1/a/b",
    "https://10.0.0.5/a/b", "https://192.168.1.1/a/b", "https://172.16.0.1/a/b", "https://169.254.169.254/latest/meta-data",
    "https://[::1]/a/b", "https://[::ffff:127.0.0.1]/a/b", "https://[fd00::1]/a", "https://2130706433/a/b",
    "https://0x7f.0.0.1/a/b", "https://0177.0.0.1/a/b", "https://127.1/a/b", "https://metadata.google.internal/a",
    "https://instance-data/a", "https://printer.local/a", "https://svc.internal/a", "https://1.2.3.4.nip.io.arpa/a",
    "https://gіthub.com/a/b",                                   # Cyrillic i (homograph)
    "https://xn--gthub-n4a.com/a/b@evil.com",                    # "@" in the path is a URL with userinfo-ish trick
    "https://git.example.org\\@evil.com/a",
])
def test_any_git_refuses_internal_and_literal_hosts(url):
    with pytest.raises(InvalidRepo):
        ref = parse("git", url)
        check_host(ref.host, PUBLIC_DNS)


@pytest.mark.parametrize("answers", [
    ["127.0.0.1"], ["10.1.2.3"], ["169.254.169.254"], ["100.64.0.1"], ["::1"], ["fe80::1"], ["fc00::1"],
    ["::ffff:10.0.0.1"], ["2002:0a00:0001::1"], ["0.0.0.0"], ["224.0.0.1"], ["140.82.112.3", "192.168.0.1"],
])
def test_dns_answers_must_all_be_public(answers):
    with pytest.raises(InvalidRepo, match="private or internal"):
        check_host("git.example.org", lambda h: answers)


def test_dns_failure_and_empty_answers_are_refused():
    def boom(h): raise OSError("nxdomain")
    with pytest.raises(InvalidRepo, match="could not be resolved"):
        check_host("git.example.org", boom)
    with pytest.raises(InvalidRepo):
        check_host("git.example.org", lambda h: [])


def test_public_host_passes_and_returns_the_addresses():
    assert check_host("git.example.org", lambda h: ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"])
    assert check_hostname("GitHub.com.") == "github.com"


# ---- anonymous visibility probe (no token ever)
def _net(handler, run=None):
    seen = []

    def h(req):
        seen.append(req)
        return handler(req)
    return ScmNet(resolver=PUBLIC_DNS, http=httpx.Client(transport=httpx.MockTransport(h)), run=run or subprocess.run), seen


@pytest.mark.parametrize("provider,repo,body,status,want", [
    ("github", "o/r", {"private": False}, 200, PUBLIC), ("github", "o/r", {"private": True}, 200, PRIVATE),
    ("github", "o/r", {}, 404, PRIVATE), ("github", "o/r", {}, 503, UNKNOWN),
    ("gitlab", "g/p", {"visibility": "public"}, 200, PUBLIC), ("gitlab", "g/p", {}, 404, PRIVATE),
    ("bitbucket", "w/r", {"is_private": False}, 200, PUBLIC), ("bitbucket", "w/r", {"is_private": True}, 200, PRIVATE),
    ("bitbucket", "w/r", {}, 403, PRIVATE), ("bitbucket", "w/r", {}, 429, UNKNOWN),
])
def test_visibility_probe(provider, repo, body, status, want):
    net, seen = _net(lambda req: httpx.Response(status, json=body))
    assert net.visibility(parse(provider, repo)) == want
    assert len(seen) == 1 and "authorization" not in {k.lower() for k in seen[0].headers}
    assert {"github": "api.github.com", "gitlab": "gitlab.com", "bitbucket": "api.bitbucket.org"}[provider] == seen[0].url.host


def test_github_anonymous_rate_limit_is_unknown_not_private():
    net, _ = _net(lambda req: httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={"message": "API rate limit exceeded"}))
    assert net.visibility(parse("github", "o/r")) == UNKNOWN


def test_probe_does_not_follow_redirects():
    net, seen = _net(lambda req: httpx.Response(302, headers={"location": "http://169.254.169.254/"}))
    assert net.visibility(parse("github", "o/r")) == UNKNOWN and len(seen) == 1


@pytest.mark.parametrize("rc,stderr,want", [
    (0, "", PUBLIC), (128, "fatal: could not read Username for 'https://dev.azure.com': terminal prompts disabled", PRIVATE),
    (128, "remote: TF401019: not found", PRIVATE), (128, "fatal: unable to access: Could not resolve host", UNKNOWN),
])
def test_azure_and_any_git_use_hardened_anonymous_ls_remote(rc, stderr, want):
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, rc, "", stderr)
    net, _ = _net(lambda req: httpx.Response(500), run=run)
    assert net.visibility(parse("azure", "org/proj/repo")) == want
    argv, kw = calls[0]
    assert argv[:1] == ["git"] and "ls-remote" in argv and argv[-1] == "https://dev.azure.com/org/proj/_git/repo"
    for flag in ("protocol.allow=never", "protocol.https.allow=always", "http.followRedirects=false", "credential.helper=",
                 "http.curloptResolve=dev.azure.com:443:140.82.112.3"):
        assert flag in argv
    assert kw["env"]["GIT_TERMINAL_PROMPT"] == "0" and kw["timeout"] <= 30


def test_ls_remote_rechecks_dns_before_running_git():
    ran = []
    net = ScmNet(resolver=lambda h: ["10.0.0.1"], http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))),
                 run=lambda argv, **kw: ran.append(argv))
    with pytest.raises(InvalidRepo):
        net.visibility(parse("git", "https://git.example.org/a/b"))
    assert ran == []


def test_git_argv_pins_ipv6_in_brackets_and_env_has_no_credentials():
    assert "http.curloptResolve=h.example:443:[2606:2800::1]" in git_argv("h.example", "2606:2800::1")
    env = git_env()
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_ASKPASS"] == "/bin/false"


def test_build_adapter_maps_providers_and_any_git_has_none():
    from remediation.scm.azure import AzureDevOpsAdapter
    from remediation.scm.bitbucket import BitbucketAdapter
    from remediation.scm.github import GitHubAdapter
    from remediation.scm.gitlab import GitLabAdapter
    tp = lambda: "t0ken-value"                      # noqa: E731
    for prov, repo, cls in (("github", "o/r", GitHubAdapter), ("gitlab", "g/p", GitLabAdapter),
                            ("bitbucket", "w/r", BitbucketAdapter), ("azure", "o/p/r", AzureDevOpsAdapter)):
        a = R.build_adapter(parse(prov, repo), tp)
        assert isinstance(a, cls) and a.guard.allowed_repo.lower() == parse(prov, repo).repo_id.lower()
    gh = R.build_adapter(parse("github", "o/r"), tp)
    assert gh.guard.dry_run is False              # a connection's own token opens real PRs
    with pytest.raises(InvalidRepo):
        R.build_adapter(parse("git", "https://git.example.org/a/b"), tp)
