import io, json, logging, os, pytest
from remediation import obs, evidence
from remediation.secrets import FileSecretProvider, SecretNotFound, AwsSecretsManagerProvider, provider_from_env, tenant_secret_name
from remediation.packs import load_pack, export_okf
from remediation.ecosystems import detect, REGISTRY
from conftest import KB, REPOS


def test_file_secrets_and_traversal_guard(tmp_path):
    (tmp_path / "remediation__tenants__t1__x").write_text("v\n")
    p = FileSecretProvider(tmp_path)
    assert p.get(tenant_secret_name("t1", "x")) == "v"
    for bad in ("../etc/passwd", ".hidden", "missing"):
        with pytest.raises(SecretNotFound): p.get(bad)


def test_aws_provider_uses_secrets_manager_client():
    class C:
        def get_secret_value(self, SecretId): return {"SecretString": "shh-" + SecretId}
    assert AwsSecretsManagerProvider("us-east-1", client=C()).get("n") == "shh-n"


def test_provider_selection_and_no_plain_env_secrets(monkeypatch):
    assert isinstance(provider_from_env({"SECRET_PROVIDER": "file"}), FileSecretProvider)
    with pytest.raises(ValueError): provider_from_env({"SECRET_PROVIDER": "env"})     # there is deliberately no env-var secret backend


def test_json_logs_with_redaction_and_request_id():
    buf = io.StringIO(); obs.setup_logging("INFO", buf); obs.request_id.set("rid-1")
    obs.log(logging.getLogger("t"), logging.INFO, "hello", job="j1", authorization="Bearer abc", api_key="k")
    d = json.loads(buf.getvalue())
    assert d["request_id"] == "rid-1" and d["job"] == "j1" and d["authorization"] == "[redacted]" and d["api_key"] == "[redacted]"


def test_metrics_exposition_and_span_noop():
    obs.JOBS.labels("verified").inc()
    with obs.span("x", a=1): pass
    assert b'jobs_total{outcome="verified"}' in obs.metrics_text()


def test_packs_are_short_and_carry_facts_and_export():
    for n in ("python-pip", "npm"):
        p = load_pack(KB / "packs", n)
        assert p and len(p.skill_md.splitlines()) < 25 and p.skill_md.startswith("---")
        assert p.data["test_command"] and p.data["override_mechanics"]
    ex = export_okf(load_pack(KB / "packs", "npm"))
    assert ex["records"][0]["subject"] == "acme-http@2.0.0"


def test_ecosystem_detection_and_stub_maturity():
    assert detect(REPOS / "py-yamlish").name == "pip" and detect(REPOS / "npm-templ").name == "npm"
    assert REGISTRY["cargo"].maturity.startswith("experimental") and REGISTRY["composer"].maturity.startswith("experimental")
    with pytest.raises(NotImplementedError): REGISTRY["cargo"].declared_deps(None)


def test_devidp_refuses_without_flag(monkeypatch):
    monkeypatch.delenv("DEV_IDP", raising=False)
    from remediation.devidp import create_app
    with pytest.raises(SystemExit): create_app()


def test_evidence_markdown_contains_required_sections():
    ev = {"outcome": "verified", "confidence": "high", "plan": [{"package": "p", "current": "1", "chosen": "2", "status": "fix_found", "advisories": ["A"], "rejected": [{"version": "1.5", "why": "cooldown"}]}],
          "gates": [{"name": "test_delta", "status": "pass", "summary": "s", "detail": {"baseline": {"passed": 3}, "after": {"passed": 3}, "lost": []}}], "diff": "--- a\n+++ b"}
    md = evidence.render_markdown(ev, "J")
    for n in ("Plan", "Gate results", "Test delta", "Diff", "rejected `1.5`"): assert n in md


def test_evidence_markdown_for_unverifiable_gate_does_not_crash():
    ev = {"outcome": "unverifiable", "confidence": "low", "plan": [], "diff": "",
          "gates": [{"name": "test_delta", "status": "unverifiable", "summary": "red", "detail": {"reason": "baseline red: 1 failing"}}]}
    assert "baseline red" in evidence.render_markdown(ev, "J")
