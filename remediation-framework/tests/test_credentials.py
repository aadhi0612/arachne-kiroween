"""STS session-tag credential vendor (spec 3.2) and the scoped DynamoDB store binding. STS is stubbed; no AWS calls."""
import datetime as dt
import logging

import boto3
import pytest
from botocore.stub import Stubber

from remediation.store.credentials import NO_VALUE, ScopedCredentialStore, ScopedCredentialVendor
from remediation.store.item import ItemBackedStore
from remediation.store.memory_items import MemoryItemStore
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope

ROLE = "arn:aws:iam::111122223333:role/arachne-dev-data"
T0 = dt.datetime(2026, 11, 14, 12, 0, tzinfo=dt.timezone.utc)
SECRET = "SECRETzzSENTINEL0123456789abcdefghijKLMN"
TOKEN = "TOKENzzSENTINEL" + "x" * 40
TAG_KEYS = ["tenant_id", "account_id", "email_key", "identity_key"]


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def _sts():
    return boto3.client("sts", region_name="eu-west-2", aws_access_key_id="testing", aws_secret_access_key="testing")


def _resp(n, expires):
    return {"Credentials": {"AccessKeyId": f"ASIAEXAMPLE{n:05d}", "SecretAccessKey": f"{SECRET}{n}",
                            "SessionToken": f"{TOKEN}{n}", "Expiration": expires},
            "AssumedRoleUser": {"AssumedRoleId": f"AROAEXAMPLE:s{n}", "Arn": f"{ROLE}/s{n}"}}


def _expect(stub, n, expires, tenant, account, ek, ik):
    stub.add_response("assume_role", _resp(n, expires), {
        "RoleArn": ROLE,
        "RoleSessionName": ScopedCredentialVendor.session_name(tenant, account, ek, ik),
        "DurationSeconds": 900,
        "Tags": [{"Key": "tenant_id", "Value": tenant}, {"Key": "account_id", "Value": account},
                 {"Key": "email_key", "Value": ek}, {"Key": "identity_key", "Value": ik}],
        "TransitiveTagKeys": TAG_KEYS,
    })


def test_vendor_caches_per_tuple_and_refreshes():
    sts, clock = _sts(), Clock(T0)
    vendor = ScopedCredentialVendor(sts, ROLE, clock=clock)
    exp = T0 + dt.timedelta(seconds=900)
    with Stubber(sts) as stub:
        _expect(stub, 1, exp, "t1", "a1", "ek1", "ik1")
        _expect(stub, 2, exp, "t2", "a1", "ek1", "ik1")
        first = vendor.credentials_for("t1", "a1", "ek1", "ik1")
        assert first["aws_access_key_id"] == "ASIAEXAMPLE00001"
        assert first["aws_secret_access_key"] == f"{SECRET}1" and first["aws_session_token"] == f"{TOKEN}1"
        assert first["expiration"] == exp
        clock.now = T0 + dt.timedelta(seconds=300)
        assert vendor.credentials_for("t1", "a1", "ek1", "ik1") is first  # cached: no second AssumeRole
        # a tuple differing in any one key is a different session
        assert vendor.credentials_for("t2", "a1", "ek1", "ik1")["aws_access_key_id"] == "ASIAEXAMPLE00002"
        clock.now = exp - dt.timedelta(seconds=61)
        assert vendor.credentials_for("t1", "a1", "ek1", "ik1") is first  # still more than 60 s left
        stub.assert_no_pending_responses()
        _expect(stub, 3, exp + dt.timedelta(seconds=900), "t1", "a1", "ek1", "ik1")
        clock.now = exp - dt.timedelta(seconds=60)
        fresh = vendor.credentials_for("t1", "a1", "ek1", "ik1")  # 60 s before expiry: refreshed
        assert fresh["aws_access_key_id"] == "ASIAEXAMPLE00003"
        assert vendor.credentials_for("t1", "a1", "ek1", "ik1") is fresh
        stub.assert_no_pending_responses()


def test_vendor_tenantless_person_gets_sentinel_tag_not_empty():
    sts = _sts()
    vendor = ScopedCredentialVendor(sts, ROLE, clock=Clock(T0))
    with Stubber(sts) as stub:
        _expect(stub, 1, T0 + dt.timedelta(seconds=900), NO_VALUE, "a1", "ek1", "ik1")
        vendor.credentials_for(None, "a1", "ek1", "ik1")
        stub.assert_no_pending_responses()
    # the sentinel can never prefix a real (uuid / hex) id, so `T#${tag}*` matches no tenant partition
    assert NO_VALUE and not NO_VALUE[0].isalnum()


@pytest.mark.parametrize("bad", ["", "*", "t*", "t?", "a b", "T#x", NO_VALUE, "x" * 257, 7])
def test_vendor_refuses_unsafe_tag_values(bad):
    vendor = ScopedCredentialVendor(_sts(), ROLE, clock=Clock(T0))
    for pos in range(4):
        args = ["t1", "a1", "ek1", "ik1"]
        args[pos] = bad
        with pytest.raises(ValueError):
            vendor.credentials_for(*args)


def test_vendor_ttl_bounds():
    for ttl in (899, 3601):
        with pytest.raises(ValueError):
            ScopedCredentialVendor(_sts(), ROLE, ttl_s=ttl)


def test_vendor_never_logs_credentials(caplog):
    sts, clock = _sts(), Clock(T0)
    vendor = ScopedCredentialVendor(sts, ROLE, clock=clock)
    caplog.set_level(logging.DEBUG)  # root and every library logger (botocore included)
    exp = T0 + dt.timedelta(seconds=900)
    with Stubber(sts) as stub:
        _expect(stub, 1, exp, "t1", "a1", "ek1", "ik1")
        _expect(stub, 2, exp + dt.timedelta(seconds=900), "t1", "a1", "ek1", "ik1")
        stub.add_client_error("assume_role", "AccessDenied", "not authorized to perform sts:TagSession")
        creds = vendor.credentials_for("t1", "a1", "ek1", "ik1")
        vendor.credentials_for("t1", "a1", "ek1", "ik1")
        clock.now = exp
        vendor.credentials_for("t1", "a1", "ek1", "ik1")
        clock.now = exp + dt.timedelta(seconds=900)
        with pytest.raises(Exception) as err:
            vendor.credentials_for("t1", "a1", "ek1", "ik1")
    ours = [r for r in caplog.records if r.name == "remediation.store.credentials"]
    assert len(ours) >= 3, "the vendor logs issuance, cache hits and failure (without secrets)"
    texts = [caplog.text] + [r.getMessage() for r in caplog.records] + [repr(r.args) for r in caplog.records]
    texts += [repr(vendor), str(vendor), str(err.value), repr(err.value)]
    for secret in (SECRET, TOKEN):
        assert not any(secret in t for t in texts), "credential material reached a log line, repr or error"
    assert "ASIAEXAMPLE00001" not in caplog.text  # not even the access key id
    assert creds["aws_secret_access_key"].startswith(SECRET)  # the caller does get them


class FakeVendor:
    def __init__(self):
        self.calls = []

    def credentials_for(self, tenant_id, account_id, email_key, identity_key):
        """Caches per tuple, as the real vendor does within a session's lifetime."""
        tup = (tenant_id, account_id, email_key, identity_key)
        self.calls.append(tup)
        n = sorted(set(self.calls), key=self.calls.index).index(tup) + 1
        return {"aws_access_key_id": f"AK{n}", "aws_secret_access_key": "s", "aws_session_token": "t",
                "expiration": T0 + dt.timedelta(seconds=900)}


def _scoped():
    base = ItemBackedStore(MemoryItemStore(), b"salt" * 8, backend="dynamodb", clock=lambda: T0)
    made = []

    def items_for(creds):
        made.append(creds["aws_access_key_id"])
        return MemoryItemStore()

    vendor = FakeVendor()
    return base, vendor, made, ScopedCredentialStore(base, vendor, items_for)


def test_scoped_store_binds_people_with_vended_items():
    base, vendor, made, store = _scoped()
    acct = base.bind(PreAuthScope()).accounts.sign_in("github", "sub-1", "p@example.com", True, "P")
    ek, ik = base.bind(PersonScope(acct.id)).ledger.keys_for(acct.id)
    tid = "0b9e6a2e-0000-4000-8000-000000000001"
    repos = store.bind(TenantScope(tid, acct.id))
    assert vendor.calls == [(tid, acct.id, ek, ik)]
    assert repos.jobs.items is not base.items and repos.ledger.items is repos.jobs.items
    assert repos.audit is not None and store.audit is base.audit  # audit stays on the audit-append path
    again = store.bind(TenantScope(tid, acct.id))
    assert again.jobs.items is repos.jobs.items and made == ["AK1"]  # same credentials -> same client
    store.bind(PersonScope(acct.id))
    assert vendor.calls[-1] == (None, acct.id, ek, ik)
    store.bind(TenantScope(tid))  # a tenant scope without a person: tenant tag only
    assert vendor.calls[-1] == (tid, None, None, None)


def test_scoped_store_keeps_base_role_for_preauth_and_system():
    base, vendor, _, store = _scoped()
    assert store.bind(PreAuthScope()).accounts.items is base.items
    assert store.bind(SystemScope("reaper")).jobs.items is base.items
    assert vendor.calls == []


def test_open_store_wraps_dynamodb_only_when_flag_set(monkeypatch):
    from remediation.store.factory import open_store
    client = boto3.client("dynamodb", region_name="eu-west-2", aws_access_key_id="x", aws_secret_access_key="x")
    monkeypatch.delenv("ARACHNE_SCOPED_CREDENTIALS", raising=False)
    plain = open_store("dynamodb", salt=b"s" * 32, env="dev", client=client)
    assert not isinstance(plain, ScopedCredentialStore)
    monkeypatch.setenv("ARACHNE_SCOPED_CREDENTIALS", "1")
    with pytest.raises(ValueError):
        open_store("dynamodb", salt=b"s" * 32, env="dev", client=client)  # no data role named
    scoped = open_store("dynamodb", salt=b"s" * 32, env="dev", client=client, credential_vendor=FakeVendor())
    assert isinstance(scoped, ScopedCredentialStore)
    assert not isinstance(open_store("memory", salt=b"s" * 32), ScopedCredentialStore)
