"""Private-repository clone: the token only ever reaches one git process's environment, never argv/URL/logs, and the
feature is off unless ARACHNE_PRIVATE_REPOS=1."""
import base64
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from remediation import service as S
from remediation.clone_credentials import DefaultCloneCredentials
from remediation.scm.probe import CLONE_USERS, clone_auth_env, redact
from remediation.scm.registry import from_params
from remediation.secrets import SecretNotFound, scm_secret_name

TOKEN = "glpat-SECRET-token-value-123"


class Store:
    def __init__(self, d=None, boom=False): self.d, self.boom = d or {}, boom

    def get(self, name):
        if self.boom: raise OSError("throttled " + TOKEN)
        if name not in self.d: raise SecretNotFound(name)
        return self.d[name]


class Net:
    """Stands in for ScmNet: records every git call; `script` decides each result."""
    def __init__(self, script): self.script, self.calls = list(script), []

    def check(self, ref): return ["203.0.113.9"]

    def run(self, argv, **kw):
        self.calls.append((argv, kw))
        rc, err = self.script.pop(0)
        return subprocess.CompletedProcess(argv, rc, "", err)


def block(provider="gitlab", visibility="private", token=True):
    host = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}[provider]
    return {"provider": provider, "host": host, "repo_id": "grp/proj", "visibility": visibility, "token": token}


def svc(net, store=None):
    s = S.Service.__new__(S.Service)          # no backend needed: only the clone path is exercised
    s.scm_net, s.secret_store, s.clone_credentials = net, store, None
    return s


def project(b, tenant="t1"):
    return {"id": "p1", "tenant_id": tenant, "params": {"scm": b}}


@pytest.fixture
def on(monkeypatch): monkeypatch.setenv(S.PRIVATE_REPOS_ENV, "1")


def test_auth_env_is_basic_header_scoped_to_host_and_redact_covers_forms():
    ref = from_params(block())
    env = clone_auth_env(ref, TOKEN)
    assert env["GIT_CONFIG_KEY_0"] == "http.https://gitlab.com/.extraheader"
    assert env["GIT_CONFIG_VALUE_0"] == "Authorization: Basic " + base64.b64encode(f"oauth2:{TOKEN}".encode()).decode()
    leaked = f"fatal {TOKEN} {env['GIT_CONFIG_VALUE_0'].split()[-1]}"
    assert TOKEN not in redact(leaked, TOKEN) and env["GIT_CONFIG_VALUE_0"].split()[-1] not in redact(leaked, TOKEN)
    assert set(CLONE_USERS) == {"github", "gitlab", "bitbucket"}


def test_flag_off_refuses_private_exactly_as_before(monkeypatch):
    monkeypatch.delenv(S.PRIVATE_REPOS_ENV, raising=False)
    with pytest.raises(S.PrivateRepoUnsupported) as e:
        S.Service.require_public(project(block()))
    assert e.value.code == "private_repo_unsupported"
    S.Service.require_public(project(block(visibility="public")))       # public is never refused


def test_flag_on_needs_a_token_and_a_supported_provider(on):
    with pytest.raises(S.PrivateNeedsToken):
        S.Service.require_public(project(block(token=False)))
    b = block(); b["provider"] = "azure"
    with pytest.raises(S.PrivateNeedsToken):
        S.Service.require_public(project(b))
    S.Service.require_public(project(block()))                           # has a token: allowed


def test_private_clone_sends_token_only_in_env(on, tmp_path):
    net = Net([(0, "")])
    s = svc(net, Store({scm_secret_name("t1", "p1"): TOKEN}))
    dest = tmp_path / "w"; dest.mkdir()
    s._clone_connection(block(), dest, project(block()))
    (argv, kw), = net.calls
    assert TOKEN not in " ".join(argv) and "oauth2" not in " ".join(argv)       # never argv or URL
    assert "core.hooksPath=/dev/null" in argv
    assert kw["env"]["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")


def test_public_repo_clones_anonymously(on, tmp_path):
    net = Net([(0, "")])
    s = svc(net, Store())
    dest = tmp_path / "w"; dest.mkdir()
    s._clone_connection(block(visibility="public"), dest, project(block(visibility="public")))
    assert "GIT_CONFIG_COUNT" not in net.calls[0][1]["env"]


def test_refused_token_asks_to_reconnect_and_never_leaks(on, tmp_path):
    net = Net([(128, f"fatal: Authentication failed for https://x:{TOKEN}@gitlab.com/grp/proj")])
    s = svc(net, Store({scm_secret_name("t1", "p1"): TOKEN}))
    dest = tmp_path / "w"; dest.mkdir()
    with pytest.raises(S.ScmReauthRequired) as e:
        s._clone_connection(block(), dest, project(block()))
    assert e.value.code == "scm_reauth" and TOKEN not in str(e.value)


def test_missing_secret_is_needs_token(on, tmp_path):
    s = svc(Net([]), Store())
    with pytest.raises(S.PrivateNeedsToken):
        s._clone_connection(block(), tmp_path, project(block()))


def test_store_outage_is_transient_and_message_has_no_token():
    prov = DefaultCloneCredentials(SimpleNamespace(secret_store=Store(boom=True)))
    with pytest.raises(S.CloneCredentialUnavailable) as e:
        prov.token("t1", {"id": "p1"})
    assert TOKEN not in str(e.value)
    assert DefaultCloneCredentials(SimpleNamespace(secret_store=Store())).token("t1", {"id": "p1"}) is None




# ---- phase 2/3: job-scoped credentials, dispatcher minting, refresh
def test_job_scoped_reads_only_its_own_secret():
    from remediation.clone_credentials import JobScopedCredentials
    name = scm_secret_name("t1", "p1")
    c = SimpleNamespace(get_secret_value=lambda SecretId: {"SecretString": TOKEN})
    jc = JobScopedCredentials(name, c)
    assert jc.token("t1", {"id": "p1"}) == TOKEN
    assert jc.token("t1", {"id": "other"}) is None and jc.token("t2", {"id": "p1"}) is None
    assert TOKEN not in repr(jc)
    bad = JobScopedCredentials(name, SimpleNamespace(get_secret_value=lambda SecretId: (_ for _ in ()).throw(OSError(TOKEN))))
    with pytest.raises(S.CloneCredentialUnavailable) as e:
        bad.token("t1", {"id": "p1"})
    assert TOKEN not in str(e.value)


def test_job_scoped_from_env_strips_the_credentials_from_the_environment(monkeypatch):
    from remediation import clone_credentials as CC
    env = {"CLONE_SECRET_NAME": "n", "CLONE_AWS_ACCESS_KEY_ID": "AKIA", "CLONE_AWS_SECRET_ACCESS_KEY": "s", "CLONE_AWS_SESSION_TOKEN": "t", "X": "1"}
    from remediation import aws
    monkeypatch.setattr(aws, "scoped_client", lambda *a, **k: SimpleNamespace())
    assert CC.job_scoped_from_env(env) is not None
    assert env == {"X": "1"}
    assert CC.job_scoped_from_env({"X": "1"}) is None


def _dispatcher(role=True, vis="private", token=True, monkeypatch=None):
    from remediation.dispatcher import CodeBuildDispatcher
    d = CodeBuildDispatcher.__new__(CodeBuildDispatcher)
    b = block(visibility=vis, token=token)
    d.svc = SimpleNamespace(_project=lambda t, p: project(b, t) | {"id": p}, scm_block=S.Service.scm_block,
                            require_public=S.Service.require_public, clone_refresh=None)
    calls = []
    d.sts = SimpleNamespace(assume_role=lambda **kw: calls.append(kw) or {"Credentials": {"AccessKeyId": "AK", "SecretAccessKey": "SK", "SessionToken": "ST"}},
                            get_caller_identity=lambda: {"Account": "123456789012"})
    return d, calls


def test_dispatcher_mints_one_secret_scoped_session(monkeypatch):
    import json as J
    monkeypatch.setenv(S.PRIVATE_REPOS_ENV, "1"); monkeypatch.setenv("TENANT_SECRET_READER_ROLE_ARN", "arn:aws:iam::1:role/r")
    d, calls = _dispatcher()
    env = d.clone_env({"id": "j1", "tenant_id": "t1", "project_id": "p1"})
    assert {e["name"] for e in env} == {"CLONE_SECRET_NAME", "CLONE_AWS_ACCESS_KEY_ID", "CLONE_AWS_SECRET_ACCESS_KEY", "CLONE_AWS_SESSION_TOKEN"}
    kw = calls[0]; pol = J.loads(kw["Policy"])
    assert kw["DurationSeconds"] == 900 and pol["Statement"][0]["Action"] == "secretsmanager:GetSecretValue"
    assert pol["Statement"][0]["Resource"].endswith(scm_secret_name("t1", "p1") + "-??????") and "*" not in pol["Statement"][0]["Resource"].replace("??????", "")


def test_dispatcher_mints_nothing_for_public_flag_off_or_no_role(monkeypatch):
    monkeypatch.setenv("TENANT_SECRET_READER_ROLE_ARN", "arn:aws:iam::1:role/r")
    monkeypatch.delenv(S.PRIVATE_REPOS_ENV, raising=False)
    d, calls = _dispatcher()
    assert d.clone_env({"id": "j", "tenant_id": "t1", "project_id": "p1"}) == []
    monkeypatch.setenv(S.PRIVATE_REPOS_ENV, "1")
    d, calls = _dispatcher(vis="public")
    assert d.clone_env({"id": "j", "tenant_id": "t1", "project_id": "p1"}) == [] and not calls
    monkeypatch.delenv("TENANT_SECRET_READER_ROLE_ARN")
    d, calls = _dispatcher()
    assert d.clone_env({"id": "j", "tenant_id": "t1", "project_id": "p1"}) == [] and not calls


def test_refresher_noops_without_linked_by_and_asks_reauth_for_expired_link(monkeypatch):
    import json as J
    from remediation.clone_refresh import make_refresher
    from remediation.oauth_tokens import link_secret_name
    store = Store({link_secret_name("gitlab", "t1", "acct"): J.dumps({"token": "tok12345", "expired": True})})
    sv = SimpleNamespace(secret_store=store, scm_block=S.Service.scm_block, secrets=None)
    r = make_refresher(sv, {}, "https://x.test")
    r("t1", project(block()))                                              # no linked_by (a pasted token): nothing to renew
    with pytest.raises(S.ScmReauthRequired):
        r("t1", project({**block(), "linked_by": "acct"}))
    r("t1", project(block(provider="github") | {"linked_by": "acct"}))     # GitHub tokens do not expire here


class ListNet(Net):
    """Like Net, but `ls-tree` answers with `tree` and every call's stdin is kept."""
    def __init__(self, tree): super().__init__([]); self.tree, self.inputs = tree, []

    def run(self, argv, **kw):
        self.calls.append((argv, kw)); self.inputs.append(kw.get("input"))
        return subprocess.CompletedProcess(argv, 0, "\n".join(self.tree) if "ls-tree" in argv else "", "")


def test_scan_clone_is_partial_and_fetches_only_dependency_files_wherever_they_are(on, tmp_path):
    tree = ["README.md", "src/app.py", "services/api/requirements.txt", "services/web/package.json", "node_modules/x/package.json",
            "vendor/y/go.mod", "a/b/c/d/e/f/g/package.json", "docs/a*b/package.json", "go.mod"]
    net = ListNet(tree)
    s = svc(net, Store({scm_secret_name("t1", "p1"): TOKEN}))
    dest = tmp_path / "w"; dest.mkdir()
    s._clone_connection(block(), dest, project(block()), manifests_only=True)
    clone, ls, sparse, checkout = [c[0] for c in net.calls]
    assert "--filter=blob:none" in clone and "--no-checkout" in clone and "ls-tree" in ls
    wanted = net.inputs[2].split()
    assert wanted == ["/go.mod", "/services/api/requirements.txt", "/services/web/package.json"]      # no vendored, too deep, glob or source files
    assert "--stdin" in sparse and "checkout" in checkout and all(TOKEN not in " ".join(c) for c in (clone, ls, sparse, checkout))
    assert all("GIT_CONFIG_VALUE_0" in c[1]["env"] for c in net.calls)       # every step that talks to the host is authenticated


def test_scan_wanted_rules():
    w = S.Service.scan_wanted
    assert w("requirements-dev.txt") and w("a/b/pom.xml") and w("x/App.csproj") and w("Gemfile.lock")
    assert not w("node_modules/a/package.json") and not w("a/b/c/d/e/f/g/package.json") and not w("src/main.py")
    assert not w("docs/*/package.json") and not w("notes.txt")


def test_limit_message_is_a_sentence_not_a_dict():
    from remediation.connections import limit_message
    d = SimpleNamespace(detail={"limit": 3, "used": 3, "plan": "free", "options": ["upgrade"]})
    m = limit_message(d)
    assert isinstance(m, str) and "3" in m and "free" in m and "[object" not in m
    assert isinstance(limit_message(SimpleNamespace(detail={})), str)
