"""ProjectRepo on the ItemStore: `T#t/PROJ#p` plus the repo sentinel `T#t/REPO#<repo>` (replaces
UNIQUE (tenant_id, repo)). Connecting a new repo is ONE transaction (spec 2.5): tenant meta ConditionCheck (the
foreign key to tenants), sentinel and project Put `attribute_not_exists`, and, when the scope names a person, the
`A#actor/LIMITS` v bump conditioned on the v read before it, so concurrent connects by one person serialise. Re-saving
a repo the tenant already has is today's ON CONFLICT DO UPDATE: the same project id, name and params replaced, no
LIMITS bump (not a new connection)."""
from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Callable

from remediation.store import keys
from remediation.store.errors import ConditionFailed, TransactionConflict
from remediation.store.item.accounts import iso
from remediation.store.item.jobs import _failed, _parse, retrying
from remediation.store.items import Add, Check, Delete, Eq, Exists, ItemStore, NotExists, Put, Set, Update
from remediation.store.scopes import Scope, as_id, acting_person, check_tenant_data_call

MODES = ("suggest", "create_with_approval", "auto_safe")
DEFAULT_MODE = "suggest"


def project_out(i: dict, tenant_id: str) -> dict:
    """Legacy `projects` row keys, plus mode / generate_tests. Tolerates items written before Task 36 (test hooks)."""
    pid = i.get("project_id") or i["SK"][len(keys.SK_PROJECT):]
    params = i.get("params")
    return {"id": pid, "tenant_id": tenant_id, "name": i.get("name"), "scm_provider": i.get("scm_provider", "github"),
            "repo": i.get("repo"), "local_path": i.get("local_path"),
            "params": json.loads(params) if isinstance(params, str) else (params or {}),
            "mode": i.get("mode", DEFAULT_MODE), "generate_tests": bool(i.get("generate_tests", True)),
            "created_at": _parse(i.get("created_at"))}


class ItemProjectRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def add_project(self, tenant_id, name, repo, local_path=None, params=None, scm="github") -> str:
        t = as_id(tenant_id)
        check_tenant_data_call(self.scope, t, repo)
        actor = acting_person(self.scope)
        params_text = json.dumps(params or {}, default=str)
        sentinel = keys.repo_unique_key(t, repo)

        def attempt(n: int) -> str:
            existing = self.items.get(sentinel)
            if existing is not None:
                pid = existing["project_id"]
                self.items.write(Update(keys.project_key(t, pid), [Set("name", name), Set("params", params_text)],
                                        Exists("PK")))
                return pid
            ops, pid = [], str(uuid.uuid4())
            if actor is not None:
                limits = self.items.get(keys.limits_key(actor))
                v = limits.get("v") if limits else None
                ops.append(Update(keys.limits_key(actor), [Add("v", 1)], NotExists("v") if v is None else Eq("v", v)))
            item = {"type": "project", "project_id": pid, "tenant_id": t, "name": name, "repo": repo,
                    "scm_provider": scm, "local_path": local_path, "params": params_text, "mode": DEFAULT_MODE,
                    "generate_tests": True, "created_at": iso(self.clock())}
            ops = [Check(keys.tenant_meta_key(t), Exists("PK")),
                   Put(sentinel, {"type": "repo_sentinel", "project_id": pid, "repo": repo}, NotExists("PK")),
                   Put(keys.project_key(t, pid), item, NotExists("PK")), *ops]
            try:
                self.items.transact(ops)
            except TransactionConflict as e:
                if _failed(e, 0):
                    raise LookupError("tenant not found") from None
                raise  # the repo was connected meanwhile, or LIMITS v moved: re-read and decide again
            return pid

        return retrying(attempt)

    def projects(self, tenant_id) -> list[dict]:
        t = as_id(tenant_id)
        check_tenant_data_call(self.scope, t)
        out, start = [], None
        while True:
            page = self.items.query("main", keys.tenant_partition(t), sk_prefix=keys.SK_PROJECT, start=start)
            out += [project_out(i, t) for i in page.items]
            if page.next is None:
                return sorted(out, key=lambda p: (p["name"] or "", p["id"]))
            start = page.next

    def get(self, tenant_id, project_id) -> dict | None:
        t, p = as_id(tenant_id), as_id(project_id)
        check_tenant_data_call(self.scope, t, p)
        i = self.items.get(keys.project_key(t, p))
        return None if i is None else project_out(i, t)

    def by_repo(self, tenant_id, repo) -> dict | None:
        t = as_id(tenant_id)
        check_tenant_data_call(self.scope, t, repo)
        s = self.items.get(keys.repo_unique_key(t, repo))
        return None if s is None else self.get(t, s["project_id"])

    def delete(self, tenant_id, project_id) -> bool:
        """Disconnect: the project item and its repo sentinel in one transaction. The person's repo count is derived
        from project items (count_owned), so it drops with them. Findings and past jobs stay (history)."""
        t, p = as_id(tenant_id), as_id(project_id)
        check_tenant_data_call(self.scope, t, p)
        i = self.items.get(keys.project_key(t, p))
        if i is None:
            return False
        try:
            self.items.transact([Delete(keys.project_key(t, p), Exists("PK")),
                                 Delete(keys.repo_unique_key(t, i["repo"]), Eq("project_id", p))])
        except TransactionConflict:
            return False
        return True

    def update_settings(self, tenant_id, project_id, mode: str, generate_tests: bool) -> None:
        t, p = as_id(tenant_id), as_id(project_id)
        check_tenant_data_call(self.scope, t, p)
        validate_settings(mode, generate_tests)
        try:
            self.items.write(Update(keys.project_key(t, p), [Set("mode", mode), Set("generate_tests", generate_tests)],
                                    Exists("PK")))
        except ConditionFailed:
            raise LookupError("project not found") from None


def validate_settings(mode, generate_tests) -> None:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if not isinstance(generate_tests, bool):
        raise ValueError("generate_tests must be a bool")
