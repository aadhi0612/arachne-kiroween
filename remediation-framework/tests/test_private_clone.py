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


