"""DynamoDB table schema (spec 1.1): five tables keyed on generic `PK`/`SK`, sparse GSIs `GSIn` on `GSInPK`/`GSInSK`
(ProjectionType ALL, so index queries return whole items), on-demand capacity. One definition feeds the DynamoDB
adapter, the DynamoDB Local test fixture and the generated Terraform input (`export_terraform`)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TableDef:
    logical: str
    gsis: tuple[str, ...]
    stream: str | None  # StreamViewType, or None for no stream
    ttl_attr: str = "ttl"


TABLES: dict[str, TableDef] = {
    t.logical: t
    for t in (
        TableDef("main", ("GSI1", "GSI2", "GSI3"), "NEW_AND_OLD_IMAGES"),
        TableDef("ledger", ("GSI1",), None),
        TableDef("billing", ("GSI1",), None),
        TableDef("audit", (), "NEW_AND_OLD_IMAGES"),
        TableDef("advisories", ("GSI1",), "NEW_AND_OLD_IMAGES"),
    )
}


def table_name(env: str, logical: str) -> str:
    if logical not in TABLES:
        raise ValueError(f"unknown table {logical!r}")
    return f"arachne-{env}-{logical}"


def gsi_attrs(gsi: str) -> tuple[str, str]:
    return f"{gsi}PK", f"{gsi}SK"


def create_table_kwargs(env: str, t: TableDef) -> dict:
    """boto3 `CreateTable` arguments for one table. TTL is set separately (UpdateTimeToLive) and is not enabled here."""
    attrs = ["PK", "SK"] + [a for g in t.gsis for a in gsi_attrs(g)]
    kw: dict = {
        "TableName": table_name(env, t.logical),
        "BillingMode": "PAY_PER_REQUEST",
        "AttributeDefinitions": [{"AttributeName": a, "AttributeType": "S"} for a in attrs],
        "KeySchema": [{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
    }
    if t.gsis:
        kw["GlobalSecondaryIndexes"] = [
            {
                "IndexName": g,
                "KeySchema": [{"AttributeName": gsi_attrs(g)[0], "KeyType": "HASH"}, {"AttributeName": gsi_attrs(g)[1], "KeyType": "RANGE"}],
                "Projection": {"ProjectionType": "ALL"},
            }
            for g in t.gsis
        ]
    if t.stream:
        kw["StreamSpecification"] = {"StreamEnabled": True, "StreamViewType": t.stream}
    return kw


def export_terraform(path: Path) -> None:
    """Write the env-independent table list as JSON for the Terraform data module (`name` is the suffix after
    `arachne-<env>-`). Deterministic output: sorted keys, two-space indent, trailing newline."""
    tables = {
        t.logical: {
            "name": t.logical,
            "hash_key": "PK",
            "range_key": "SK",
            "attributes": [{"name": a, "type": "S"} for a in ["PK", "SK"] + [a for g in t.gsis for a in gsi_attrs(g)]],
            "gsis": [{"name": g, "hash_key": gsi_attrs(g)[0], "range_key": gsi_attrs(g)[1], "projection_type": "ALL"} for g in t.gsis],
            "stream_view_type": t.stream,
            "ttl_attribute": t.ttl_attr,
            "billing_mode": "PAY_PER_REQUEST",
        }
        for t in TABLES.values()
    }
    doc = {"_generated_by": "remediation.store.schema.export_terraform; do not edit by hand", "tables": tables}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
