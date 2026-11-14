"""Least-privilege IAM policy documents (spec 3.2) and their generated Terraform templates."""
import json
import re

import pytest

from conftest import ROOT
from remediation.store.iam import (
    SYSTEM_JOBS,
    data_role_policy,
    preauth_role_policy,
    render_policies,
    system_role_policy,
)

POLICY_DIR = ROOT / "infra/terraform/serverless/policies"
TABLE = "arn:aws:dynamodb:${region}:${account_id}:table/arachne-${env}-"

# Spec 3.2, written out here as literals (never imported from the module under test). The spec abbreviates the fifth as
# `U#P#${...ek}#${...ik}*`; it is the pair-counter partition `U#P#<email_key>#<identity_key>`, spelled with the same
# principal-tag variables as the second and third.
SPEC_3_2_LEADING_KEYS = [
    "T#${aws:PrincipalTag/tenant_id}*",
    "A#${aws:PrincipalTag/account_id}*",
    "U#E#${aws:PrincipalTag/email_key}*",
    "U#I#${aws:PrincipalTag/identity_key}*",
    "U#P#${aws:PrincipalTag/email_key}#${aws:PrincipalTag/identity_key}*",
]
# Real DynamoDB IAM actions this module may grant. There is no `dynamodb:TransactWriteItems` IAM action: a transaction
# is authorised per item through PutItem/UpdateItem/DeleteItem/ConditionCheckItem (and TransactGetItems through GetItem).
KNOWN_ACTIONS = {"dynamodb:GetItem", "dynamodb:Query", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
                 "dynamodb:ConditionCheckItem"}
READ_ACTIONS = {"dynamodb:GetItem", "dynamodb:Query"}


def _all_policies():
    yield "data", data_role_policy()
    yield "preauth", preauth_role_policy()
    for job in sorted(SYSTEM_JOBS):
        yield f"system-{job}", system_role_policy(job)


def _leading(stmt):
    return stmt.get("Condition", {}).get("ForAllValues:StringLike", {}).get("dynamodb:LeadingKeys")


def test_system_jobs_are_exactly_the_brief_set():
    assert set(SYSTEM_JOBS) == {"ledger_reaper", "plan_sweep", "queue", "billing_webhook", "advisory_fanout",
                                "audit_append", "advisory_sync"}
    with pytest.raises(ValueError):
        system_role_policy("everything")


def test_data_role_leading_keys_exact():
    pol = data_role_policy()
    items = [s for s in pol["Statement"] if s["Sid"] == "DataItems"]
    assert len(items) == 1
    assert _leading(items[0]) == SPEC_3_2_LEADING_KEYS
    assert items[0]["Resource"] == [TABLE + "main", TABLE + "ledger"]
    # every data statement is bound by LeadingKeys, only ever to spec 3.2's patterns, and refuses a missing key
    # (ForAllValues over an absent key would otherwise be vacuously true)
    for s in pol["Statement"]:
        assert _leading(s), s["Sid"]
        assert set(_leading(s)) <= set(SPEC_3_2_LEADING_KEYS), s["Sid"]
        assert s["Condition"]["Null"] == {"dynamodb:LeadingKeys": "false"}, s["Sid"]


def test_data_role_no_system_index_grants():
    pol = data_role_policy()
    resources = [r for s in pol["Statement"] for r in s["Resource"]]
    assert set(resources) == {TABLE + "main", TABLE + "ledger", TABLE + "main/index/GSI2"}
    index_stmts = [s for s in pol["Statement"] if any("/index/" in r for r in s["Resource"])]
    assert len(index_stmts) == 1
    assert index_stmts[0]["Resource"] == [TABLE + "main/index/GSI2"]
    assert index_stmts[0]["Action"] == ["dynamodb:Query"]
    assert _leading(index_stmts[0]) == ["T#${aws:PrincipalTag/tenant_id}*"]


def test_no_wildcard_actions():
    for name, pol in _all_policies():
        assert pol["Version"] == "2012-10-17"
        sids = [s["Sid"] for s in pol["Statement"]]
        assert len(sids) == len(set(sids)), name
        for s in pol["Statement"]:
            assert re.fullmatch(r"[A-Za-z0-9]+", s["Sid"]), (name, s["Sid"])
            assert s["Effect"] == "Allow", (name, s["Sid"])
            assert not {"NotAction", "NotResource", "NotPrincipal"} & set(s), (name, s["Sid"])
            assert s["Action"] and set(s["Action"]) <= KNOWN_ACTIONS, (name, s["Sid"], s["Action"])
            assert all("*" not in a for a in s["Action"]), (name, s["Sid"])
            for r in s["Resource"]:
                assert r.startswith(TABLE) and "*" not in r, (name, s["Sid"], r)


def test_audit_role_has_no_delete():
    audit = system_role_policy("audit_append")
    assert all("dynamodb:DeleteItem" not in s["Action"] for s in audit["Statement"])
    assert {r for s in audit["Statement"] for r in s["Resource"]} == {TABLE + "audit"}
    # and no other role can touch the audit table at all
    for name, pol in _all_policies():
        if name != "system-audit_append":
            assert all(not r.startswith(TABLE + "audit") for s in pol["Statement"] for r in s["Resource"]), name


def test_preauth_role_prefixes_only():
    pol = preauth_role_policy()
    sentinels = {"EMAIL#*", "IDENT#*", "SESS#*", "INVTOK#*", "TOMB#*"}
    seen = set()
    for s in pol["Statement"]:
        assert s["Resource"] == [TABLE + "main"], s["Sid"]
        lk = _leading(s)
        assert lk, s["Sid"]
        assert s["Condition"]["Null"] == {"dynamodb:LeadingKeys": "false"}, s["Sid"]
        assert set(lk) <= sentinels | {"A#*"}, s["Sid"]
        assert not ("A#*" in lk and set(lk) & sentinels), "person reads and sentinel writes share no statement"
        if "A#*" in lk:
            assert set(s["Action"]) <= READ_ACTIONS, "the pre-auth role only reads person partitions"
        seen |= set(lk)
    assert seen == sentinels | {"A#*"}
    assert not any(p.startswith(("T#", "U#")) for p in seen)


def _substitute(text: str, values: dict) -> str:
    """What Terraform `templatefile` does to these files: `${var}` -> value, `$${` -> `${`."""
    out = re.sub(r"(?<!\$)\$\{(account_id|region|env)\}", lambda m: values[m.group(1)], text)
    return out.replace("$${", "${")


def _expected_files():
    files = {"data_role.json.tftpl": data_role_policy(), "preauth_role.json.tftpl": preauth_role_policy()}
    files.update({f"system_{job}.json.tftpl": system_role_policy(job) for job in SYSTEM_JOBS})
    return files


def test_rendered_templates_in_sync(tmp_path):
    render_policies(tmp_path)
    fresh = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert set(fresh) == set(_expected_files())
    assert POLICY_DIR.is_dir(), "run store.iam.render_policies to generate infra/terraform/serverless/policies"
    committed = {p.name: p.read_bytes() for p in POLICY_DIR.iterdir() if p.is_file()}
    assert set(committed) == set(fresh), "policies dir has stale or missing files: regenerate with render_policies"
    for name in fresh:
        assert committed[name] == fresh[name], f"{name} is stale: regenerate with store.iam.render_policies"
    values = {"account_id": "111122223333", "region": "eu-west-2", "env": "dev"}
    for name, policy in _expected_files().items():
        text = committed[name].decode()
        # the only live template variables are the three; every IAM policy variable is escaped for templatefile
        assert set(re.findall(r"(?<!\$)\$\{([^}]*)\}", text)) <= {"account_id", "region", "env"}, name
        assert "%{" not in text, name
        assert "111122223333" not in text and "arachne-dev-" not in text, name
        rendered = json.loads(_substitute(text, values))
        expected = json.loads(_substitute(json.dumps(policy).replace("${aws:", "$${aws:"), values))
        assert rendered == expected, name
    data = json.loads(_substitute(committed["data_role.json.tftpl"].decode(), values))
    assert data["Statement"][0]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == SPEC_3_2_LEADING_KEYS
    assert data["Statement"][0]["Resource"][0] == "arn:aws:dynamodb:eu-west-2:111122223333:table/arachne-dev-main"
