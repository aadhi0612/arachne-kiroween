"""Table schema (spec 1.1), key builders (spec 1.2) and the generated Terraform table list."""
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from conftest import ROOT
from remediation.store import keys
from remediation.store.items import ItemKey
from remediation.store.schema import TABLES, TableDef, create_table_kwargs, export_terraform, table_name

TABLES_JSON = ROOT / "infra/terraform/serverless/modules/data/tables.json"


def test_tables_match_spec_1_1():
    assert TABLES == {
        "main": TableDef("main", ("GSI1", "GSI2", "GSI3"), "NEW_AND_OLD_IMAGES"),
        "ledger": TableDef("ledger", ("GSI1",), None),
        "billing": TableDef("billing", ("GSI1",), None),
        "audit": TableDef("audit", (), "NEW_AND_OLD_IMAGES"),
        "advisories": TableDef("advisories", ("GSI1",), "NEW_AND_OLD_IMAGES"),
    }
    assert all(t.ttl_attr == "ttl" for t in TABLES.values())


def test_table_name():
    assert table_name("dev", "main") == "arachne-dev-main"
    with pytest.raises(ValueError):
        table_name("dev", "nope")


def test_create_table_kwargs_uses_generic_keys_and_projection_all():
    kw = create_table_kwargs("dev", TABLES["main"])
    assert kw["TableName"] == "arachne-dev-main"
    assert kw["BillingMode"] == "PAY_PER_REQUEST"
    assert kw["KeySchema"] == [{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}]
    names = {d["AttributeName"]: d["AttributeType"] for d in kw["AttributeDefinitions"]}
    assert names == {a: "S" for a in ("PK", "SK", "GSI1PK", "GSI1SK", "GSI2PK", "GSI2SK", "GSI3PK", "GSI3SK")}
    assert [g["IndexName"] for g in kw["GlobalSecondaryIndexes"]] == ["GSI1", "GSI2", "GSI3"]
    assert all(g["Projection"] == {"ProjectionType": "ALL"} for g in kw["GlobalSecondaryIndexes"])
    assert kw["StreamSpecification"] == {"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"}
    ledger = create_table_kwargs("dev", TABLES["ledger"])
    assert "StreamSpecification" not in ledger
    assert "GlobalSecondaryIndexes" not in create_table_kwargs("dev", TABLES["audit"])


def test_tables_json_in_sync(tmp_path):
    out = tmp_path / "tables.json"
    export_terraform(out)
    assert TABLES_JSON.exists(), "run export_terraform to generate the committed tables.json"
    assert out.read_bytes() == TABLES_JSON.read_bytes(), "tables.json is stale: regenerate it with store.schema.export_terraform"
    data = json.loads(out.read_text())
    assert data["tables"]["main"]["gsis"][0] == {"name": "GSI1", "hash_key": "GSI1PK", "range_key": "GSI1SK", "projection_type": "ALL"}


def test_keys_match_spec_examples():
    assert keys.reservation_key("ek", "j") == ItemKey("ledger", "U#E#ek", "R#j")
    assert keys.tenant_meta_key("t") == ItemKey("main", "T#t", "META")
    assert keys.membership_tenant_key("t", "a") == ItemKey("main", "T#t", "MEM#a")
    assert keys.membership_person_key("a", "t") == ItemKey("main", "A#a", "MEM#t")
    assert keys.account_profile_key("a") == ItemKey("main", "A#a", "PROFILE")
    assert keys.identity_person_key("a", "github", "42") == ItemKey("main", "A#a", "IDENT#github#42")
    assert keys.email_sentinel_key("x@y.z") == ItemKey("main", "EMAIL#x@y.z", "EMAIL")
    assert keys.identity_sentinel_key("github", "42") == ItemKey("main", "IDENT#github#42", "IDENT")
    assert keys.tombstone_key("h", "2026-11") == ItemKey("main", "TOMB#h", "P#2026-11")
    assert keys.invitation_key("t", "i") == ItemKey("main", "T#t", "INVITE#i")
    assert keys.invite_token_key("h") == ItemKey("main", "INVTOK#h", "INVTOK")
    assert keys.session_key("h") == ItemKey("main", "SESS#h", "SESS")
    assert keys.session_person_key("a", "h") == ItemKey("main", "A#a", "SESS#h")
    assert keys.project_key("t", "p") == ItemKey("main", "T#t", "PROJ#p")
    assert keys.repo_unique_key("t", "o/r") == ItemKey("main", "T#t", "REPO#o/r")
    assert keys.connection_key("t", "c") == ItemKey("main", "T#t", "CONN#c")
    assert keys.finding_key("t", "p", "lodash", "4.17.0", "GHSA-1") == ItemKey("main", "T#t", "FIND#p#lodash#4.17.0#GHSA-1")
    assert keys.dependency_key("t", "p", "npm", "lodash") == ItemKey("main", "T#t", "DEP#p#npm#lodash")
    assert keys.job_key("t", "j") == ItemKey("main", "T#t", "JOB#j")
    assert keys.job_idempotency_key("t", "k") == ItemKey("main", "T#t", "IDEMP#k")
    assert keys.job_event_key("t", "j", "2026-11-11T00:00:00Z", 3) == ItemKey("main", "T#t#JOB#j", "EV#2026-11-11T00:00:00Z#3")
    assert keys.approval_key("t", "j", "major") == ItemKey("main", "T#t", "APPR#j#major")
    assert keys.webhook_delivery_key("t", "d") == ItemKey("main", "T#t", "WHD#d")
    assert keys.sync_run_key("osv", "2026-11-11T00:00:00Z", "r") == ItemKey("main", "SYNC#osv", "2026-11-11T00:00:00Z#r")
    assert keys.rate_limit_key("a", "mcp") == ItemKey("main", "A#a", "RL#mcp")
    assert keys.rate_limit_day_key("a", "mcp", "2026-11-12") == ItemKey("main", "A#a", "RL#mcp#D#2026-11-12")
    assert keys.account_partition("a") == "A#a" and keys.tenant_partition("t") == "T#t"
    assert keys.membership_person_key("a", "t").sk.startswith(keys.SK_MEMBERSHIP)
    assert keys.identity_person_key("a", "p", "s").sk.startswith(keys.SK_IDENTITY)
    assert keys.session_person_key("a", "h").sk.startswith(keys.SK_SESSION)
    assert keys.invitation_key("t", "i").sk.startswith(keys.SK_INVITE)
    assert keys.project_key("t", "p").sk.startswith(keys.SK_PROJECT)
    # ledger
    assert keys.email_counter_key("ek", "2026-11") == ItemKey("ledger", "U#E#ek", "P#2026-11")
    assert keys.identity_counter_key("ik", "2026-11") == ItemKey("ledger", "U#I#ik", "P#2026-11")
    assert keys.pair_counter_key("ek", "ik", "2026-11") == ItemKey("ledger", "U#P#ek#ik", "P#2026-11")
    assert keys.counter_keys("ek", "ik", "2026-11") == (
        ItemKey("ledger", "U#E#ek", "P#2026-11"),
        ItemKey("ledger", "U#I#ik", "P#2026-11"),
        ItemKey("ledger", "U#P#ek#ik", "P#2026-11"),
    )
    assert keys.usage_event_key("ek", "ts", "reserve", "j") == ItemKey("ledger", "U#E#ek", "EV#ts#reserve#j")
    assert keys.usage_request_key("ek", "r") == ItemKey("ledger", "U#E#ek", "REQ#r")
    assert keys.usage_request_ref_key("r") == ItemKey("ledger", "REQID#r", "REQID")
    assert keys.pending_request_keys("ek", "ik") == (
        ItemKey("ledger", "U#E#ek", "REQPENDING"),
        ItemKey("ledger", "U#I#ik", "REQPENDING"),
    )
    # billing
    assert keys.plan_key("pro") == ItemKey("billing", "PLAN#pro", "PLAN")
    assert keys.account_plan_key("a") == ItemKey("billing", "A#a", "PLAN")
    assert keys.billing_customer_key("a") == ItemKey("billing", "A#a", "CUSTOMER")
    assert keys.subscription_key("a") == ItemKey("billing", "A#a", "SUB")
    assert keys.invoice_key("a", "in_1") == ItemKey("billing", "A#a", "INVOICE#in_1")
    assert keys.invoice_sentinel_key("in_1") == ItemKey("billing", "INV#in_1", "INV")
    assert keys.billing_event_key("stripe", "evt_1") == ItemKey("billing", "BEV#stripe#evt_1", "BEV")
    assert keys.usage_report_key("k") == ItemKey("billing", "UREP#k", "UREP")
    # audit
    assert keys.chain_head_key("T#t") == ItemKey("audit", "CH#T#t", "HEAD")
    assert keys.audit_entry_key("SYS", 7) == ItemKey("audit", "CH#SYS", "E#000000000007")
    # advisories
    assert keys.advisory_package_key("npm", "lodash", "GHSA-1") == ItemKey("advisories", "PKG#npm#lodash", "ADV#GHSA-1")
    assert keys.advisory_head_key("GHSA-1") == ItemKey("advisories", "ADV#GHSA-1", "META")
    assert keys.alias_key("CVE-2020-1", "GHSA-1") == ItemKey("advisories", "ALIAS#CVE-2020-1", "ADV#GHSA-1")
    assert keys.enrichment_key("CVE-2020-1") == ItemKey("advisories", "CVE#CVE-2020-1", "ENRICH")


def test_every_key_targets_a_known_table():
    import inspect
    builders = [f for n, f in vars(keys).items() if n.endswith(("_key", "_keys")) and inspect.isfunction(f)]
    assert len(builders) >= 44
    for f in builders:
        args = [1 if p.annotation in ("int", int) else "x" for p in inspect.signature(f).parameters.values()]
        got = f(*args)
        for k in got if isinstance(got, tuple) else (got,):
            assert isinstance(k, ItemKey) and k.table in TABLES and k.pk and k.sk, f.__name__


def test_audit_entry_key_sorts_numerically():
    assert keys.audit_entry_key("c", 9).sk < keys.audit_entry_key("c", 10).sk


def test_shard_is_stable_sha256_mod_n():
    assert keys.shard("job-1") == int(hashlib.sha256(b"job-1").hexdigest(), 16) % 8
    assert keys.shard("job-1", 3) == int(hashlib.sha256(b"job-1").hexdigest(), 16) % 3
    assert {keys.shard(str(i)) for i in range(200)} == set(range(8))


def test_period_of_is_utc_year_month():
    assert keys.period_of(datetime(2026, 1, 31, 23, 59, 59, tzinfo=timezone.utc)) == "2026-01"
    # 00:30 on 1 Feb at UTC+2 is still January in UTC
    assert keys.period_of(datetime(2026, 2, 1, 0, 30, tzinfo=timezone(timedelta(hours=2)))) == "2026-01"
    with pytest.raises(ValueError):
        keys.period_of(datetime(2026, 2, 1))  # naive: ambiguous, refused
