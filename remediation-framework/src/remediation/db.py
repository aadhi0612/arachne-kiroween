"""Postgres access. Two roles: owner (migrations only) and rem_app (non-superuser, subject to RLS).

Every tenant-scoped transaction sets `app.tenant_id` (transaction-local); RLS enforces isolation in the DB,
not just in application code.  No in-memory state: queue, approvals, audit, webhooks all live in Postgres.
This is the Postgres backend's connection layer only: application code reaches it through the storage ports
(store.postgres.PostgresStore); service.py, mcp/server.py and api/ never import it.
"""
from __future__ import annotations
import contextlib, uuid
from pathlib import Path
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"


def migrate(owner_url: str) -> None:
    from alembic import command
    from alembic.config import Config
    cfg = Config(str(MIGRATIONS.parent / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", owner_url.replace("%", "%%"))
    command.upgrade(cfg, "head")


class Database:
    def __init__(self, url: str):
        self.engine: Engine = create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)

    @contextlib.contextmanager
    def tenant(self, tenant_id: str | uuid.UUID, admin: bool = False):
        with self.engine.begin() as c:
            c.execute(text("SELECT set_config('app.tenant_id', :t, true), set_config('app.admin', :a, true)"),
                      {"t": str(tenant_id), "a": "on" if admin else "off"})
            yield c

    @contextlib.contextmanager
    def account(self, account_id: str | uuid.UUID):
        """Per-person scope: sets `app.account_id` (transaction-local) for the account-scoped RLS policies."""
        with self.engine.begin() as c:
            c.execute(text("SELECT set_config('app.account_id', :a, true)"), {"a": str(account_id)})
            yield c

    @contextlib.contextmanager
    def system(self):
        """No tenant context: only SECURITY DEFINER functions (claim_job, reap, list_tenants, audit) work here."""
        with self.engine.begin() as c:
            yield c

    def ping(self) -> bool:
        with self.engine.connect() as c:
            return c.execute(text("select 1")).scalar() == 1

    # ---- tenants / projects
    def create_tenant(self, name: str, max_concurrency: int = 2) -> str:
        tid = str(uuid.uuid4())
        with self.tenant(tid, admin=True) as c:
            c.execute(text("INSERT INTO tenants(id,name,max_concurrency) VALUES (:i,:n,:m)"), {"i": tid, "n": name, "m": max_concurrency})
        return tid

    def list_tenants(self):
        with self.system() as c:
            return [dict(r._mapping) for r in c.execute(text("SELECT * FROM list_tenants()"))]

    def add_project(self, tenant_id, name, repo, local_path=None, params=None, scm="github") -> str:
        import json
        pid = str(uuid.uuid4())
        with self.tenant(tenant_id) as c:
            c.execute(text("INSERT INTO projects(id,tenant_id,name,scm_provider,repo,local_path,params) VALUES (:i,:t,:n,:s,:r,:l,CAST(:p AS jsonb)) "
                           "ON CONFLICT (tenant_id,repo) DO UPDATE SET params=EXCLUDED.params, name=EXCLUDED.name"),
                      {"i": pid, "t": str(tenant_id), "n": name, "s": scm, "r": repo, "l": local_path, "p": json.dumps(params or {})})
            return c.execute(text("SELECT id FROM projects WHERE repo=:r"), {"r": repo}).scalar().__str__()

    def projects(self, tenant_id):
        with self.tenant(tenant_id) as c:
            return [dict(r._mapping) for r in c.execute(text("SELECT * FROM projects ORDER BY name"))]

    def audit(self, tenant_id, actor, action, resource=None, detail=None):
        import json
        with self.system() as c:
            return c.execute(text("SELECT audit_append(CAST(:t AS uuid), :a, :ac, :r, CAST(:d AS jsonb))"),
                             {"t": str(tenant_id) if tenant_id else None, "a": actor, "ac": action, "r": resource, "d": json.dumps(detail or {})}).scalar()

    def audit_verify(self) -> int:
        with self.system() as c:
            return c.execute(text("SELECT audit_verify()")).scalar()
