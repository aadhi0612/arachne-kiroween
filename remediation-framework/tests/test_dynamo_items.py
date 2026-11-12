"""DynamoItemStore: the SAME conformance suite as the in-memory engine, run against DynamoDB Local, plus adapter checks.

`item_backend` is a factory of fresh stores, parametrised over `memory` and `dynamodb` (DynamoDB Local in Docker; the
dynamodb half skips with a reason when Docker is unavailable).
"""
import threading
import uuid
from decimal import Decimal

import pytest
from botocore.exceptions import ClientError

from itemstore_conformance import CASES, K, run_conformance
from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, TransactionConflict
from remediation.store.items import Add, Check, Delete, Eq, In, ItemKey, NotExists, Put, Set, Update
from remediation.store.schema import table_name


def tok(name: str) -> str:
    """ClientRequestTokens are account-wide on DynamoDB (not per table), so tests use unique ones (at most 36 chars)."""
    return f"{name}-{uuid.uuid4().hex[:24]}"


@pytest.mark.parametrize("name", sorted(CASES))
def test_conformance_case(item_backend, name):
    CASES[name](item_backend())


def test_run_conformance_runs_every_case(item_backend):
    run_conformance(item_backend)


# Behaviour beyond the shared suite, asserted on both backends ------------------------------------------------------
def test_transact_token_is_idempotent_and_detects_mismatch(item_backend):
    s = item_backend()
    acts = [Put(K("A"), {"n": 1}, NotExists("PK"))]
    t1 = tok("t1")
    s.transact(acts, token=t1)
    s.transact(acts, token=t1)  # replay inside the window: no ConditionalCheckFailed, no double apply
    with pytest.raises(IdempotentParameterMismatch):
        s.transact([Put(K("B"), {})], token=t1)
    with pytest.raises(TransactionConflict):
        s.transact(acts, token=tok("t2"))
    assert s.get(K("B")) is None


def test_token_must_be_1_to_36_characters(item_backend):
    s = item_backend()
    for bad in ("", "x" * 37):
        with pytest.raises(ValueError):
            s.transact([Put(K("A"), {})], token=bad)
    assert s.get(K("A")) is None
    s.transact([Put(K("A"), {})], token=str(uuid.uuid4()))  # a uuid (36 chars) is the longest allowed


def test_failed_transaction_does_not_consume_its_token(item_backend):
    s = item_backend()
    s.write(Put(K("A"), {}))
    t = tok("t")
    with pytest.raises(TransactionConflict):
        s.transact([Put(K("A"), {}, NotExists("PK"))], token=t)
    s.write(Delete(K("A")))
    s.transact([Put(K("A"), {}, NotExists("PK"))], token=t)
    assert s.get(K("A")) is not None


def test_reserved_words_as_attribute_names(item_backend):
    s = item_backend()
    s.write(Put(K("A"), {"name": "x", "status": "queued", "ttl": 5, "size": 1, "v": 1, "values": ["a"]}))
    s.write(Update(K("A"), [Set("status", "running"), Add("v", 1), Set("name", "y")], Eq("status", "queued")))
    s.transact([Check(K("A"), In("status", ["running", "done"]))])
    item = s.get(K("A"))
    assert item["status"] == "running" and item["v"] == 2 and item["name"] == "y"


def test_attribute_names_with_dots_and_hashes_are_one_attribute(item_backend):
    s = item_backend()
    s.write(Put(K("A"), {"a.b": 1, "#x": 2, ":y": 3}))
    s.write(Update(K("A"), [Add("a.b", 1), Set("#x", 5)], Eq(":y", 3)))
    assert s.get(K("A")) == {"PK": "A", "SK": "S", "a.b": 2, "#x": 5, ":y": 3}


def test_bytes_round_trip_as_bytes(item_backend):
    s = item_backend()
    s.write(Put(K("A"), {"b": b"\x00\x01", "ss": {"x", "y"}, "ns": {1, 2}}))
    item = s.get(K("A"))
    assert item["b"] == b"\x00\x01" and isinstance(item["b"], bytes)
    assert item["ss"] == {"x", "y"} and item["ns"] == {Decimal(1), Decimal(2)}


def test_unknown_index_and_write_check_rejected(item_backend):
    s = item_backend()
    with pytest.raises(ValueError):
        s.query("main", "A", index="NOPE")
    with pytest.raises(ValueError):
        s.write(Check(K("A"), NotExists("PK")))
    with pytest.raises(ValueError):
        s.transact_get([K("A"), K("A")])


def test_transact_get_across_tables(item_backend):
    s = item_backend()
    s.write(Put(ItemKey("ledger", "U#E#e", "P#2026-11"), {"consumed": 1}))
    s.write(Put(ItemKey("billing", "A#a", "PLAN"), {"plan_code": "pro"}))
    got = s.transact_get([ItemKey("billing", "A#a", "PLAN"), ItemKey("ledger", "U#E#e", "P#2026-11"), ItemKey("audit", "CH#x", "HEAD")])
    assert got[0]["plan_code"] == "pro" and got[1]["consumed"] == 1 and got[2] is None


# DynamoDB Local only ------------------------------------------------------------------------------------------------
@pytest.mark.needs_docker
def test_dynamodb_local_supports_transactions(dynamodb_local):
    """Spec 7.4 lists 'transactions in DynamoDB Local' as UNVERIFIED. This pins it: all-or-nothing, per-item
    cancellation reasons, and serialisation of racing transactions on one item."""
    route = ("DynamoDB Local does not implement TransactWriteItems faithfully: CONTROLLER, route the ledger race tests "
             "(test_ledger_concurrency and other 50-way races) to the gated `dev` run in Task 65 instead of DynamoDB Local.")
    c = dynamodb_local.client
    t = table_name("local", "main")

    def k(pk):
        return {"PK": {"S": pk}, "SK": {"S": "S"}}

    c.put_item(TableName=t, Item={**k("tx-c"), "v": {"N": "1"}})
    try:
        c.transact_write_items(TransactItems=[
            {"Put": {"TableName": t, "Item": k("tx-a")}},
            {"ConditionCheck": {"TableName": t, "Key": k("tx-c"), "ConditionExpression": "v = :v", "ExpressionAttributeValues": {":v": {"N": "9"}}}},
        ])
        pytest.fail(route + " (a false ConditionCheck did not cancel the transaction)")
    except ClientError as e:
        assert e.response["Error"]["Code"] == "TransactionCanceledException", route
        assert [r["Code"] for r in e.response["CancellationReasons"]] == ["None", "ConditionalCheckFailed"], route
    assert "Item" not in c.get_item(TableName=t, Key=k("tx-a"), ConsistentRead=True), route + " (partial commit)"

    # 20 racers each try to claim one sentinel and bump one counter in a single transaction: exactly one may win
    wins, errors = [], []

    def racer(i):
        try:
            c.transact_write_items(TransactItems=[
                {"Put": {"TableName": t, "Item": {**k("race-sentinel"), "who": {"N": str(i)}}, "ConditionExpression": "attribute_not_exists(PK)"}},
                {"Update": {"TableName": t, "Key": k("race-counter"), "UpdateExpression": "ADD n :one", "ExpressionAttributeValues": {":one": {"N": "1"}}}},
            ])
            wins.append(i)
        except ClientError as e:
            errors.append(e.response["Error"]["Code"])

    threads = [threading.Thread(target=racer, args=(i,)) for i in range(20)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    counter = c.get_item(TableName=t, Key=k("race-counter"), ConsistentRead=True)["Item"]["n"]["N"]
    assert len(wins) == 1 and counter == "1", route + f" (wins={wins}, counter={counter}, errors={errors})"
    assert set(errors) <= {"TransactionCanceledException", "TransactionConflictException"}, route


@pytest.mark.needs_docker
def test_dynamo_store_uses_env_table_names(dynamodb_local):
    from remediation.store.dynamo_items import DynamoItemStore
    s = DynamoItemStore(dynamodb_local.client, "local")
    s.write(Put(ItemKey("audit", "CH#env", "HEAD"), {"seq": 0}))
    raw = dynamodb_local.client.get_item(TableName="arachne-local-audit", Key={"PK": {"S": "CH#env"}, "SK": {"S": "HEAD"}})
    assert raw["Item"]["seq"] == {"N": "0"}


@pytest.mark.needs_docker
def test_dynamo_condition_failed_does_not_leak_item_values(dynamodb_local):
    from remediation.store.dynamo_items import DynamoItemStore
    s = DynamoItemStore(dynamodb_local.client, dynamodb_local.new_env())
    s.write(Put(K("A"), {"secret": "hunter2"}))
    with pytest.raises(ConditionFailed) as e:
        s.write(Put(K("A"), {}, NotExists("PK")))
    assert "hunter2" not in str(e.value)


@pytest.mark.needs_docker
def test_dynamo_rejects_duplicate_transaction_items_before_calling(dynamodb_local):
    """DynamoDB Local evaluates conditions before its duplicate-item check (a failing condition yields
    TransactionCanceled instead of ValidationException); the adapter rejects duplicates client-side, as real DynamoDB does."""
    from remediation.store.dynamo_items import DynamoItemStore
    s = DynamoItemStore(dynamodb_local.client, dynamodb_local.new_env())
    with pytest.raises(ValueError):
        s.transact([Put(K("D"), {}), Check(K("D"), NotExists("PK"))])
    assert s.get(K("D")) is None


def test_token_replay_ignores_dict_and_set_order(item_backend):
    s = item_backend()
    t = tok("t")
    s.transact([Put(K("A"), {"a": 1, "b": {"x", "y", "z"}, "m": {"p": 1, "q": 2}})], token=t)
    s.transact([Put(K("A"), {"m": {"q": 2, "p": 1}, "b": {"z", "y", "x"}, "a": 1})], token=t)  # same request
    with pytest.raises(IdempotentParameterMismatch):
        s.transact([Put(K("A"), {"a": 2, "b": {"x", "y", "z"}, "m": {"p": 1, "q": 2}})], token=t)


@pytest.mark.needs_docker
def test_dynamodb_local_server_facts(dynamodb_local):
    """What DynamoDB Local itself does, below the adapter's client-side validation (evidence for the Task 27 report)."""
    c = dynamodb_local.client
    t = table_name(dynamodb_local.new_env(), "main")

    def k(pk):
        return {"PK": {"S": pk}, "SK": {"S": "S"}}

    def code(fn, **kw):
        try:
            fn(**kw)
            return "OK"
        except ClientError as e:
            return e.response["Error"]["Code"]

    c.put_item(TableName=t, Item={**k("A"), "n": {"N": "1"}})
    # Ne / NotExists on an absent attribute, and on an absent item, are true
    for cond, vals in (("#m <> :v", {":v": {"N": "1"}}), ("attribute_not_exists(#m)", {})):
        for pk in ("A", "ABSENT"):
            assert code(c.update_item, TableName=t, Key=k(pk), UpdateExpression="SET hit = :h", ConditionExpression=cond,
                        ExpressionAttributeNames={"#m": "missing"}, ExpressionAttributeValues={":h": {"N": "1"}, **vals}) == "OK"
    # overlapping update paths are a ValidationException even under a false condition
    assert code(c.update_item, TableName=t, Key=k("A"), UpdateExpression="SET #v = :a ADD #v :b", ConditionExpression="n = :z",
                ExpressionAttributeNames={"#v": "v"}, ExpressionAttributeValues={":a": {"N": "1"}, ":b": {"N": "1"}, ":z": {"N": "9"}}) == "ValidationException"
    # 38 significant digits and the 1E-130 .. 9.99E+125 range
    assert code(c.put_item, TableName=t, Item={**k("N"), "n": {"N": "9" * 38}}) == "OK"
    for bad in ("9" * 39, "1E+126", "-1E+126", "1E-131"):
        assert code(c.put_item, TableName=t, Item={**k("N2"), "n": {"N": bad}}) == "ValidationException", bad
    assert code(c.update_item, TableName=t, Key=k("N"), UpdateExpression="ADD n :h", ExpressionAttributeValues={":h": {"N": "0.5"}}) == "ValidationException"
    assert code(c.update_item, TableName=t, Key=k("N"), UpdateExpression="ADD n :h", ExpressionAttributeValues={":h": {"N": "1"}}) == "OK"  # exactly 1E+38
    # duplicate items in one transaction: Local evaluates conditions first, so a failing one masks the ValidationException
    dup = [{"Put": {"TableName": t, "Item": k("D")}}, {"ConditionCheck": {"TableName": t, "Key": k("D"), "ConditionExpression": "attribute_not_exists(PK)"}}]
    assert code(c.transact_write_items, TransactItems=dup) == "TransactionCanceledException"
    dup[1]["ConditionCheck"]["ConditionExpression"] = "attribute_exists(PK)"
    assert code(c.transact_write_items, TransactItems=dup) == "ValidationException"
    assert "Item" not in c.get_item(TableName=t, Key=k("D"))
    # ClientRequestToken: replay is a no-op, changed parameters mismatch, a cancelled transaction does not keep its token
    fixed, fresh = tok("tok"), tok("tok-new")
    once = [{"Put": {"TableName": t, "Item": k("T"), "ConditionExpression": "attribute_not_exists(PK)"}}]
    assert code(c.transact_write_items, TransactItems=once, ClientRequestToken=fixed) == "OK"
    assert code(c.transact_write_items, TransactItems=once, ClientRequestToken=fixed) == "OK"
    assert code(c.transact_write_items, TransactItems=[{"Put": {"TableName": t, "Item": k("T2")}}], ClientRequestToken=fixed) == "IdempotentParameterMismatchException"
    assert code(c.transact_write_items, TransactItems=once, ClientRequestToken=fresh) == "TransactionCanceledException"
    assert code(c.transact_write_items, TransactItems=once, ClientRequestToken=fresh) == "TransactionCanceledException"
    # Local rejects ConsistentRead on a GSI (so the adapter never sends it there)
    assert code(c.query, TableName=t, IndexName="GSI1", ConsistentRead=True, KeyConditionExpression="GSI1PK = :p",
                ExpressionAttributeValues={":p": {"S": "Q"}}) == "ValidationException"


# Throttling: adapter-level bounded retry, then the port's retryable Throttled (a Busy) --------------------------------
class _FlakyClient:
    """Stands in for the boto3 client: each call pops the next scripted error code (None = succeed)."""

    def __init__(self, script):
        self.script, self.calls = list(script), 0

    def _next(self, op):
        self.calls += 1
        code = self.script.pop(0) if self.script else None
        if code is None:
            return {}
        resp = {"Error": {"Code": code, "Message": "x"}}
        if code == "TransactionCanceledException":
            resp["CancellationReasons"] = [{"Code": "ThrottlingError"}]
        raise ClientError(resp, op)

    def put_item(self, **_):
        return self._next("PutItem")

    def transact_write_items(self, **_):
        return self._next("TransactWriteItems")

    def get_item(self, **_):
        return self._next("GetItem")

    def update_item(self, **_):
        return self._next("UpdateItem")

    def delete_item(self, **_):
        return self._next("DeleteItem")


def _flaky_store(script, attempts=3):
    from remediation.store.dynamo_items import DynamoItemStore
    sleeps: list[float] = []
    client = _FlakyClient(script)
    return DynamoItemStore(client, "x", max_attempts=attempts, sleep=sleeps.append), client, sleeps


@pytest.mark.parametrize("code", ["ProvisionedThroughputExceededException", "RequestLimitExceeded", "ThrottlingException"])
def test_throttling_is_retried_with_backoff_then_succeeds(code):
    s, client, sleeps = _flaky_store([code, code, None])
    s.write(Put(K("A"), {}))
    assert client.calls == 3 and len(sleeps) == 2 and all(0 <= x <= 1 for x in sleeps)


def test_throttling_budget_exhausted_raises_throttled_busy():
    from remediation.store.errors import Busy, Throttled
    s, client, sleeps = _flaky_store(["ThrottlingException"] * 10, attempts=3)
    with pytest.raises(Throttled) as e:
        s.get(K("A"))
    assert isinstance(e.value, Busy) and e.value.retry_after_s >= 1
    assert client.calls == 3 and len(sleeps) == 2


def test_transaction_in_progress_is_retried_then_busy():
    """TransactionInProgressException (the same token still in flight) is retried with backoff like throttling, then
    surfaces as the retryable Throttled (a Busy), never as a raw ClientError."""
    from remediation.store.errors import Busy, Throttled
    s, client, sleeps = _flaky_store(["TransactionInProgressException", None])
    s.transact([Put(K("A"), {})], token="t")
    assert client.calls == 2 and len(sleeps) == 1
    s, client, _ = _flaky_store(["TransactionInProgressException"] * 5, attempts=3)
    with pytest.raises(Throttled) as e:
        s.transact([Put(K("A"), {})], token="t")
    assert isinstance(e.value, Busy) and client.calls == 3


def test_transaction_cancelled_by_throttling_is_retried():
    s, client, _ = _flaky_store(["TransactionCanceledException", None])
    s.transact([Put(K("A"), {})])
    assert client.calls == 2


def test_condition_failure_is_not_retried():
    s, client, sleeps = _flaky_store(["ConditionalCheckFailedException", None])
    with pytest.raises(ConditionFailed):
        s.write(Put(K("A"), {}, NotExists("PK")))
    assert client.calls == 1 and sleeps == []
