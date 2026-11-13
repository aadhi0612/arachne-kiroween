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
         "billing", "audit", "advisories", "sync_runs", "webhook_deliveries", "rate_limits", "notifications", "blobs")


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
      dynamodb: salt; env; client (a boto3 DynamoDB client) or endpoint_url / region; clock; audit; blobs
    Every backend also takes `session_ttl` (seconds, default accounts.sessions.DEFAULT_TTL_SECONDS). The store's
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
        return PostgresStore(db, cfg["salt"], clock=cfg.get("clock"), **_ttl(cfg))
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
    return ItemBackedStore(items, cfg["salt"], backend=backend, clock=cfg.get("clock"), audit=audit,
                           blobs=cfg.get("blobs"), **_ttl(cfg))


def _ttl(cfg: dict) -> dict:
    return {"session_ttl": int(cfg["session_ttl"])} if cfg.get("session_ttl") is not None else {}


def open_dynamo_items(env: str, *, client=None, region: str | None = None, endpoint_url: str | None = None):
    """The DynamoDB ItemStore of one environment (tables `arachne-<env>-*`); a boto3 client is made when none is given
    (default credential chain)."""
    from remediation.store.dynamo_items import DynamoItemStore
    if client is None:
        import boto3
        client = boto3.client("dynamodb", region_name=region, endpoint_url=endpoint_url)
    return DynamoItemStore(client, env)
