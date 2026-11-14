"""Choosing a storage backend and binding it to a scope.

`open_store(backend, **cfg)` returns a `Store`; `store.bind(scope)` returns `Repos`, one repository per port, every one
bound to that scope (spec 3.1). Backends: `postgres` (transitional, today's SQL), `memory` (the in-memory item engine)
and `dynamodb`; the default is env `REMEDIATION_STORE`, else `postgres`. A repository a backend does not implement yet
is a placeholder whose every attribute raises `Unsupported`.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Protocol

from remediation.store.errors import Unsupported
from remediation.store.scopes import Scope

BACKENDS = ("postgres", "memory", "dynamodb")


class UnsupportedRepo:
    """Stands in for a repository the backend does not have (yet): any use raises Unsupported."""

    def __init__(self, port: str, backend: str):
        self._port, self._backend = port, backend

    def __getattr__(self, name: str):
        if name.startswith("__"):
            raise AttributeError(name)
        raise Unsupported(f"{self._port} is not implemented on the {self._backend} backend")

    def __repr__(self) -> str:
        return f"UnsupportedRepo({self._port!r}, {self._backend!r})"


PORTS = ("accounts", "sessions", "tenants", "projects", "connections", "findings", "jobs", "approvals", "ledger", "plans",
         "billing", "audit", "advisories", "sync_runs", "webhook_deliveries", "rate_limits", "notifications", "blobs",
         "pats")


@dataclass(frozen=True)
class Repos:
    """One repository per port, all bound to the same scope."""

    scope: Scope
    backend: str
    accounts: Any = field(default=None)
    sessions: Any = field(default=None)
    tenants: Any = field(default=None)
    projects: Any = field(default=None)
    connections: Any = field(default=None)
    findings: Any = field(default=None)
    jobs: Any = field(default=None)
    approvals: Any = field(default=None)
    ledger: Any = field(default=None)
    plans: Any = field(default=None)
    billing: Any = field(default=None)
    audit: Any = field(default=None)
    advisories: Any = field(default=None)
    sync_runs: Any = field(default=None)
    webhook_deliveries: Any = field(default=None)
    rate_limits: Any = field(default=None)
    notifications: Any = field(default=None)
    blobs: Any = field(default=None)
    pats: Any = field(default=None)

    def __post_init__(self):
        for port in PORTS:
            if getattr(self, port) is None:
                object.__setattr__(self, port, UnsupportedRepo(port, self.backend))


class Store(Protocol):
    def bind(self, scope: Scope) -> Repos: ...


def open_store(backend: str | None = None, **cfg) -> Store:
    """cfg by backend:
      postgres: db (remediation.db.Database) or url; salt (bytes); clock (optional)
      memory:   salt; clock; items (optional MemoryItemStore); audit (optional event sink); blobs (optional BlobStore)
      dynamodb: salt; env; client (a boto3 DynamoDB client) or endpoint_url / region; clock; audit; blobs;
                scoped_credentials (default: env ARACHNE_SCOPED_CREDENTIALS == "1") with credential_vendor or
                data_role_arn (default env ARACHNE_DATA_ROLE_ARN): person/tenant scopes then bind over STS
                data-role sessions tagged with their keys (store.credentials, spec 3.2)
    Every backend also takes `session_ttl` (seconds, default accounts.sessions.DEFAULT_TTL_SECONDS) and `backoff_base`
    (the job queue's retry backoff base in seconds, default queue.BACKOFF_BASE_S). The store's
    `.audit` is the flat audit callable of the legacy `db.audit` shape (plus `account_id=` / `chain=`): on the item
    backends it defaults to the durable per-chain AuditSink over the same ItemStore, never an in-process recorder.
    """
    backend = backend or os.environ.get("REMEDIATION_STORE") or "postgres"
    if backend not in BACKENDS:
        raise ValueError(f"unknown store backend {backend!r}; one of {BACKENDS}")
    if "salt" not in cfg:
        raise ValueError("salt is required (the identity-hash salt)")
    if backend == "postgres":
        from remediation.store.postgres import PostgresStore
        db = cfg.get("db")
        if db is None:
            from remediation.db import Database
            db = Database(cfg["url"])
        return PostgresStore(db, cfg["salt"], clock=cfg.get("clock"), **_ttl(cfg), **_backoff(cfg))
    from remediation.store.item import ItemBackedStore
    if backend == "memory":
        from remediation.store.memory_items import MemoryItemStore
        items = cfg.get("items") or MemoryItemStore()
    else:
        items = open_dynamo_items(cfg["env"], client=cfg.get("client"), region=cfg.get("region"),
                                  endpoint_url=cfg.get("endpoint_url"))
    audit = cfg.get("audit")
    if audit is None:
        from remediation.store.item.audit import AuditSink
        audit = AuditSink(items, cfg.get("clock"))
    store = ItemBackedStore(items, cfg["salt"], backend=backend, clock=cfg.get("clock"), audit=audit,
                            blobs=cfg.get("blobs"), **_ttl(cfg), **_backoff(cfg))
    scoped = cfg.get("scoped_credentials")
    if scoped is None:
        scoped = os.environ.get("ARACHNE_SCOPED_CREDENTIALS") == "1"
    if backend == "dynamodb" and scoped:
        return _scoped_store(store, cfg)
    return store


def _scoped_store(base, cfg: dict):
    """Spec 3.2: person and tenant scopes run on STS data-role sessions tagged with their keys (store.credentials).
    cfg: `credential_vendor` (a ScopedCredentialVendor), or `data_role_arn` (else env ARACHNE_DATA_ROLE_ARN) to make
    one over a default-chain STS client."""
    from remediation.store.credentials import ScopedCredentialStore, ScopedCredentialVendor
    vendor = cfg.get("credential_vendor")
    if vendor is None:
        role = cfg.get("data_role_arn") or os.environ.get("ARACHNE_DATA_ROLE_ARN")
        if not role:
            raise ValueError("ARACHNE_SCOPED_CREDENTIALS=1 needs ARACHNE_DATA_ROLE_ARN (the tagged data role)")
        import boto3
        vendor = ScopedCredentialVendor(boto3.client("sts", region_name=cfg.get("region")), role,
                                        clock=cfg.get("clock"))

    def items_for(creds: dict):
        import boto3
        client = boto3.client("dynamodb", region_name=cfg.get("region"), endpoint_url=cfg.get("endpoint_url"),
                              **{k: creds[k] for k in ("aws_access_key_id", "aws_secret_access_key",
                                                       "aws_session_token")})
        return open_dynamo_items(cfg["env"], client=client)

    return ScopedCredentialStore(base, vendor, items_for)


def _ttl(cfg: dict) -> dict:
    return {"session_ttl": int(cfg["session_ttl"])} if cfg.get("session_ttl") is not None else {}


def _backoff(cfg: dict) -> dict:
    return {"backoff_base": int(cfg["backoff_base"])} if cfg.get("backoff_base") is not None else {}


def open_store_from_env(env, *, salt: bytes, database_url=None, clock=None) -> Store:
    """The running service's Store, chosen by `REMEDIATION_STORE` (default postgres), so that every caller (Service,
    worker, API, MCP, Entitlements, billing) shares ONE backend: there is no split between the ledger the routes read
    and the one Service charges. Settings by backend:
      postgres: `database_url()` (a callable: the URL comes from the secret store, and only this backend needs it).
      memory:   nothing (one process; for local runs and tests).
      dynamodb: ARACHNE_ENV (tables `arachne-<env>-*`), AWS_REGION, optional DYNAMO_ENDPOINT_URL (DynamoDB Local);
                optional BLOB_BUCKET + BLOB_KMS_KEY_ID for large job results and advisory raw records (S3, SSE-KMS).
    All take SESSION_TTL_SECONDS."""
    backend = env.get("REMEDIATION_STORE") or "postgres"
    if backend not in BACKENDS:
        raise ValueError(f"unknown REMEDIATION_STORE {backend!r}; one of {BACKENDS}")
    cfg: dict = {"salt": salt, "clock": clock}
    if env.get("SESSION_TTL_SECONDS"):
        cfg["session_ttl"] = int(env["SESSION_TTL_SECONDS"])
    if backend == "postgres":
        if database_url is None:
            raise ValueError("the postgres store needs database_url")
        return open_store(backend, url=database_url(), **cfg)
    if backend == "memory":
        return open_store(backend, **cfg)
    if not env.get("ARACHNE_ENV"):
        raise ValueError(f"REMEDIATION_STORE={backend} needs ARACHNE_ENV (the table prefix arachne-<env>-*)")
    blobs = None
    if env.get("BLOB_BUCKET"):
        import boto3
        from botocore.config import Config

        from remediation.store.blobs import S3BlobStore
        if not env.get("BLOB_KMS_KEY_ID"):
            raise ValueError("BLOB_BUCKET needs BLOB_KMS_KEY_ID (blobs are written with SSE-KMS)")
        s3 = boto3.client("s3", region_name=env.get("AWS_REGION"), config=Config(signature_version="s3v4"))
        blobs = S3BlobStore(s3, env["BLOB_BUCKET"], env["BLOB_KMS_KEY_ID"])
    return open_store(backend, env=env["ARACHNE_ENV"], region=env.get("AWS_REGION"),
                      endpoint_url=env.get("DYNAMO_ENDPOINT_URL") or None, blobs=blobs, **cfg)


def open_dynamo_items(env: str, *, client=None, region: str | None = None, endpoint_url: str | None = None):
    """The DynamoDB ItemStore of one environment (tables `arachne-<env>-*`); a boto3 client is made when none is given
    (default credential chain)."""
    from remediation.store.dynamo_items import DynamoItemStore
    if client is None:
        import boto3
        client = boto3.client("dynamodb", region_name=region, endpoint_url=endpoint_url)
    return DynamoItemStore(client, env)
