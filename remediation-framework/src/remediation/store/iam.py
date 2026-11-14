"""Least-privilege IAM policy documents for the DynamoDB tables (spec 3.2) and their generated Terraform templates.

Three kinds of role:
  - the **data role**, assumed per request (and per fix job) with session tags `tenant_id`, `account_id`, `email_key`,
    `identity_key` (see store.credentials); item actions on `main` and `ledger` only where every key's partition
    matches one of spec 3.2's five `dynamodb:LeadingKeys` patterns, plus `Query` on `main` `index/GSI2` (tenant-led);
    no grant on any system-only index;
  - the **pre-auth role** (sign-in, session lookup, invitation accept): the global sentinel partitions and reads of
    person partitions (`A#*`, for `keys_for`'s PROFILE and IDENT# reads);
  - one **system role per job** (SYSTEM_JOBS).

Resources are written with the Terraform `templatefile` variables `${account_id}`, `${region}` and `${env}`, never
literals. IAM policy variables (`${aws:PrincipalTag/...}`) are kept as IAM spells them in the dicts below;
`render_policies` escapes them (`$${aws:...}`) so `templatefile` leaves them for IAM.

There is no `dynamodb:TransactWriteItems` IAM action: a transaction is authorised per item through PutItem /
UpdateItem / DeleteItem / ConditionCheckItem (TransactGetItems through GetItem), so those grants cover the store's
transactions. Every LeadingKeys statement also carries `Null: {dynamodb:LeadingKeys: false}`, because `ForAllValues`
over a request without the key is vacuously true.
"""
from __future__ import annotations

import json
from pathlib import Path

TABLE_ARN = "arn:aws:dynamodb:${region}:${account_id}:table/arachne-${env}-"

GET, QUERY, PUT, UPDATE, DELETE, CHECK = (f"dynamodb:{a}" for a in (
    "GetItem", "Query", "PutItem", "UpdateItem", "DeleteItem", "ConditionCheckItem"))
READ = [GET, QUERY]
WRITE = [PUT, UPDATE, CHECK]

# spec 3.2, in its order; the fifth is the pair-counter partition `U#P#<email_key>#<identity_key>`
DATA_LEADING_KEYS = [
    "T#${aws:PrincipalTag/tenant_id}*",
    "A#${aws:PrincipalTag/account_id}*",
    "U#E#${aws:PrincipalTag/email_key}*",
    "U#I#${aws:PrincipalTag/identity_key}*",
    "U#P#${aws:PrincipalTag/email_key}#${aws:PrincipalTag/identity_key}*",
]
PREAUTH_SENTINELS = ["EMAIL#*", "IDENT#*", "SESS#*", "INVTOK#*", "TOMB#*"]
USAGE_KEYS = ["U#E#*", "U#I#*", "U#P#*"]

SYSTEM_JOBS = ("ledger_reaper", "plan_sweep", "queue", "billing_webhook", "advisory_fanout", "audit_append",
               "advisory_sync")


def _table(name: str) -> str:
    return TABLE_ARN + name


def _index(table: str, gsi: str) -> str:
    return f"{TABLE_ARN}{table}/index/{gsi}"


def _stmt(sid: str, actions: list[str], resources: list[str], leading: list[str] | None = None) -> dict:
    s: dict = {"Sid": sid, "Effect": "Allow", "Action": list(actions), "Resource": list(resources)}
    if leading is not None:
        s["Condition"] = {"ForAllValues:StringLike": {"dynamodb:LeadingKeys": list(leading)},
                          "Null": {"dynamodb:LeadingKeys": "false"}}
    return s


def _policy(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def data_role_policy() -> dict:
    return _policy(
        _stmt("DataItems", [GET, QUERY, PUT, UPDATE, DELETE, CHECK], [_table("main"), _table("ledger")],
              DATA_LEADING_KEYS),
        # GSI2 is tenant-led (`T#t#FIND`, `T#t#JOBS`); no grant on main GSI1/GSI3, ledger/billing GSI1
        _stmt("DataTenantIndex", [QUERY], [_index("main", "GSI2")], DATA_LEADING_KEYS[:1]),
    )


def preauth_role_policy() -> dict:
    return _policy(
        _stmt("PreAuthSentinels", [GET, PUT, UPDATE, DELETE, CHECK], [_table("main")], PREAUTH_SENTINELS),
        # keys_for's bootstrap reads (A#a/PROFILE, A#a/IDENT#*); IAM cannot narrow the sort key, so reads only
        _stmt("PreAuthPersonReads", READ, [_table("main")], ["A#*"]),
    )


def _system_statements(job: str) -> list[dict]:
    if job == "ledger_reaper":
        return [_stmt("ReaperIndex", [QUERY], [_index("ledger", "GSI1")], ["REAP#*"]),
                _stmt("ReaperLedger", [GET] + WRITE, [_table("ledger")], USAGE_KEYS),
                _stmt("ReaperJobCheck", [GET, CHECK], [_table("main")], ["T#*"])]
    if job == "plan_sweep":
        return [_stmt("SweepIndex", [QUERY], [_index("billing", "GSI1")], ["EXP#*"]),
                _stmt("SweepBilling", READ + WRITE, [_table("billing")], ["A#*", "PLAN#*"])]
    if job == "queue":
        return [_stmt("QueueIndex", [QUERY], [_index("main", "GSI1")], ["Q#*"]),
                _stmt("LeaseIndex", [QUERY], [_index("main", "GSI3")], ["LEASE#*"]),
                _stmt("QueueJobs", READ + WRITE, [_table("main")], ["T#*"]),
                _stmt("QueueUsage", [GET] + WRITE, [_table("ledger")], USAGE_KEYS)]
    if job == "billing_webhook":
        return [_stmt("WebhookBilling", READ + WRITE, [_table("billing")],
                      ["A#*", "BEV#*", "INV#*", "UREP#*", "PLAN#*"])]
    if job == "advisory_fanout":
        return [_stmt("FanoutDependents", [QUERY], [_index("main", "GSI1")], ["DEP#*"]),
                _stmt("FanoutAdvisories", READ, [_table("advisories")]),
                _stmt("FanoutFindings", [GET, PUT, UPDATE], [_table("main")], ["T#*"])]
    if job == "audit_append":
        return [_stmt("AuditAppend", READ + WRITE, [_table("audit")])]
    if job == "advisory_sync":
        return [_stmt("SyncAdvisories", READ + [PUT, UPDATE, DELETE, CHECK], [_table("advisories")]),
                _stmt("SyncFeedIndex", [QUERY], [_index("advisories", "GSI1")]),
                _stmt("SyncRuns", READ + [PUT, UPDATE], [_table("main")], ["SYNC#*", "SYNCSRC"])]
    raise ValueError(f"unknown system job {job!r}; one of {SYSTEM_JOBS}")


def system_role_policy(job: str) -> dict:
    return _policy(*_system_statements(job))


def _template(policy: dict) -> str:
    """Deterministic JSON (two-space indent, trailing newline) with IAM policy variables escaped for templatefile."""
    return json.dumps(policy, indent=2).replace("${aws:", "$${aws:") + "\n"


def render_policies(out_dir: Path) -> None:
    """Write every policy as `<name>.json.tftpl` for Terraform `templatefile(path, {account_id, region, env})`."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    docs = {"data_role": data_role_policy(), "preauth_role": preauth_role_policy()}
    docs.update({f"system_{job}": system_role_policy(job) for job in SYSTEM_JOBS})
    for name, policy in docs.items():
        (out / f"{name}.json.tftpl").write_text(_template(policy))
