"""AdvisoryRepo on the ItemStore (spec 1.2 `advisories` table, 4.4): global data, read by every authenticated scope,
written only by the sync job (SystemScope).

Items per advisory (ids in keys are upper-cased, so lookups by id or alias are case-insensitive like VulnStore.get):
  - per package `PKG#<eco>#<name>` / `ADV#<id>`: that package's OSV `affected` entries (JSON) plus the advisory fields a
    match needs. When those entries exceed RAW_BLOB_BYTES (huge `versions` lists) they go to the BlobStore and the item
    keeps `affected_ref`, so the item stays under the 400 KB cap.
  - head `ADV#<id>` / `META`: aliases, summary, truncated details, modified, severity, the packages list, `raw_ref`
    (BlobStore) when the raw record exceeds RAW_BLOB_BYTES, and the feed entry GSI1 `FEED#<day>#<shard>` /
    `<ingest_ts>#<id>`. The head is written LAST: it is the commit point the feed and `get` see.
  - alias `ALIAS#<alias>` / `ADV#<id>`: lookup by CVE (or any alias) across every ecosystem is one Query; no GSI.
    Several advisories may share an alias; `get` picks the lowest id.
  - KEV/EPSS stay only in `CVE#<id>` / `ENRICH` and are joined on read, so the daily EPSS refresh never rewrites heads
    (and never re-emits them on the feed).
  - `FEEDDAYS` / `DAY#<day>`: a registry of feed days, so the feed finds the next or newest non-empty day with one
    Query instead of walking the calendar.

A `put` is several single-item writes, not one transaction (an advisory may name more than 100 packages): package
items and aliases first, stale ones (from the previous version's head) deleted, then the head. A `put` whose
`modified` is not newer than the stored head's is a no-op (returns False), so a re-run of the sync writes nothing.

Feed cursor: base64url JSON `{"day": yyyy-mm-dd, "last": {shard: last GSI1SK delivered}}`. A page merges the 8 shards
of the cursor's day in GSI1SK order and moves each shard's position only past items it examined, so pages have no gaps
or duplicates. The cursor leaves a day only once that day is closed (DAY_GRACE after midnight UTC) and never passes
today. Limits: GSI reads are eventually consistent, so a head that becomes visible after a reader passed its position
is not delivered to that reader; and a bulk import into past days (feed day = OSV `modified` day) is invisible to
cursors already beyond those days.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import heapq
import json
import re
import threading
import time
from collections.abc import Callable
from decimal import Decimal

from remediation.store import keys
from remediation.store.errors import ScopeViolation
from remediation.store.item.accounts import iso
from remediation.store.item.findings import SEVERITY_RANK, severity_rank
from remediation.store.items import Delete, ItemStore, Put
from remediation.store.scopes import PersonScope, Scope, SystemScope, TenantScope, require_system
from remediation.sync.state import SyncState
from remediation.vulndb.models import Advisory, Affected, _norm_eco, package_key

SHARDS = 8
RAW_BLOB_BYTES = 300_000
DETAILS_MAX = 8_000
MAX_FEED_LIMIT = 100
MAX_SCAN = 2_000  # heads examined per feed call (filters can skip many); the cursor resumes after them
DAY_GRACE = dt.timedelta(minutes=15)
SK_TOP = "9999"  # sorts after every `<ingest_ts>#<id>`
_PAGE = 100
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def feed_shard(advisory_id: str) -> int:
    return int(hashlib.sha256(advisory_id.strip().upper().encode()).hexdigest()[:8], 16) % SHARDS


def encode_cursor(state: dict) -> str:
    raw = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(s: str) -> dict:
    """The cursor's state, strictly checked (ValueError otherwise)."""
    try:
        state = json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    except (TypeError, ValueError) as e:
        raise ValueError("malformed cursor") from e
    if not isinstance(state, dict) or set(state) != {"day", "last"}:
        raise ValueError("malformed cursor")
    day, last = state["day"], state["last"]
    if not isinstance(day, str) or not _DAY.match(day):
        raise ValueError("malformed cursor")
    dt.date.fromisoformat(day)  # ValueError on an impossible date
    if not isinstance(last, dict) or not all(
            k in {str(i) for i in range(SHARDS)} and isinstance(v, str) and v for k, v in last.items()):
        raise ValueError("malformed cursor")
    return state


def _kid(v) -> str:
    """An advisory id or alias as it appears in keys."""
    if not isinstance(v, str) or not v.strip() or "#" in v:
        raise ValueError(f"bad advisory id {v!r}")
    return v.strip().upper()


def _pkg(eco: str, name: str) -> tuple[str, str]:
    e, n = package_key(eco, name)
    if not e or not n or "#" in e or "#" in n:
        raise ValueError(f"bad package {eco!r}/{name!r}")
    return e, n


def _parse_ts(s: str):
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _not_newer(new: str, old: str | None) -> bool:
    """True when an incoming `modified` adds nothing over the stored one (unknown incoming always writes)."""
    if not new or not old:
        return False
    a, b = _parse_ts(new), _parse_ts(old)
    return a <= b if a is not None and b is not None else new <= old


def _rank(label) -> int:
    return SEVERITY_RANK.get(str(label or "UNKNOWN").upper(), 0)


class ItemAdvisoryRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None, blobs=None):
        self.items, self.scope, self.blobs = items, scope, blobs
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._days: set[str] = set()

    # scope ----------------------------------------------------------------------------------------------------------
    def _read(self) -> None:
        if not isinstance(self.scope, (TenantScope, PersonScope, SystemScope)):
            raise ScopeViolation("outside the bound scope")

    def _write(self) -> None:
        require_system(self.scope)

    # blobs ----------------------------------------------------------------------------------------------------------
    def _put_blob(self, key: str, data: bytes) -> str:
        if self.blobs is None:
            raise ValueError("record too large for an item and no BlobStore configured")
        return self.blobs.put(key, data, tenant_id=None)

    def _affected(self, item: dict) -> list[Affected]:
        if "affected_ref" in item:
            if self.blobs is None:
                raise RuntimeError("advisory affected entries are in the BlobStore, but none is configured")
            raw = self.blobs.get(item["affected_ref"], tenant_id=None)
        else:
            raw = item["affected"]
        return [Affected(a["ecosystem"], a["name"], a["ranges"], a.get("versions", [])) for a in json.loads(raw)]

    # writes (sync only) ---------------------------------------------------------------------------------------------
    def put(self, advisory: Advisory, ingest_ts: dt.datetime, raw: bytes | None = None) -> bool:
        """Store (or replace) one advisory; returns False when the stored version is not older (nothing written)."""
        self._write()
        kid = _kid(advisory.id)
        aliases = sorted({_kid(a) for a in advisory.aliases} - {kid})
        groups: dict[tuple[str, str], list[Affected]] = {}
        for af in advisory.affected:
            groups.setdefault(_pkg(af.ecosystem, af.name), []).append(af)
        old = self.items.get(keys.advisory_head_key(kid))
        if old is not None and _not_newer(advisory.modified, old.get("modified")):
            return False
        ts = iso(ingest_ts)
        day = ts[:10]
        common = {"id": advisory.id, "aliases": json.dumps(list(advisory.aliases)), "summary": advisory.summary,
                  "severity": advisory.severity, "source": advisory.source, "license": advisory.license,
                  "attribution": advisory.attribution, "verification": advisory.verification,
                  "modified": advisory.modified}
        raw_ref = self._put_blob(f"advisories/{kid}/raw.json", raw) if raw is not None and len(
            raw) > RAW_BLOB_BYTES else None
        for (eco, name), afs in groups.items():
            aff = json.dumps([{"ecosystem": a.ecosystem, "name": a.name, "ranges": a.ranges, "versions": a.versions}
                              for a in afs], separators=(",", ":"))
            item = {**common, "type": "advisory_package", "ecosystem": eco, "name": name}
            if len(aff.encode()) > RAW_BLOB_BYTES:
                digest = hashlib.sha256(f"{eco}#{name}".encode()).hexdigest()[:32]
                item["affected_ref"] = self._put_blob(f"advisories/{kid}/pkg/{digest}.json", aff.encode())
            else:
                item["affected"] = aff
            self.items.write(Put(keys.advisory_package_key(eco, name, kid), item))
        for al in aliases:
            self.items.write(Put(keys.alias_key(al, kid), {"type": "advisory_alias", "advisory_id": kid}))
        if old is not None:
            for eco, name in (tuple(p) for p in json.loads(old.get("packages", "[]"))):
                if (eco, name) not in groups:
                    self.items.write(Delete(keys.advisory_package_key(eco, name, kid)))
            for al in set(json.loads(old.get("alias_keys", "[]"))) - set(aliases):
                self.items.write(Delete(keys.alias_key(al, kid)))
        if day not in self._days:
            self.items.write(Put(keys.feed_day_key(day), {"day": day}))  # before the head: readers find the day
            self._days.add(day)
        head = {**common, "type": "advisory", "details": advisory.details[:DETAILS_MAX],
                "references": json.dumps(list(advisory.references)[:200]),
                "packages": json.dumps(sorted([list(k) for k in groups])), "alias_keys": json.dumps(aliases),
                "ecosystems": json.dumps(sorted({e for e, _ in groups})), "ingest_ts": ts,
                "GSI1PK": keys.feed_index_pk(day, feed_shard(kid)), "GSI1SK": f"{ts}#{kid}"}
        if raw_ref:
            head["raw_ref"] = raw_ref
        self.items.write(Put(keys.advisory_head_key(kid), head))
        return True

    def delete(self, advisory_id: str) -> bool:
        """Remove a withdrawn advisory (head, package items, aliases). False when it was not stored."""
        self._write()
        kid = _kid(advisory_id)
        old = self.items.get(keys.advisory_head_key(kid))
        if old is None:
            return False
        self.items.write(Delete(keys.advisory_head_key(kid)))  # first: the feed and `get` stop seeing it
        for eco, name in json.loads(old.get("packages", "[]")):
            self.items.write(Delete(keys.advisory_package_key(eco, name, kid)))
        for al in json.loads(old.get("alias_keys", "[]")):
            self.items.write(Delete(keys.alias_key(al, kid)))
        return True

    def set_enrichment(self, cve: str, kev: bool, epss: float) -> None:
        self._write()
        c = _kid(cve)
        self.items.write(Put(keys.enrichment_key(c), {"cve": c, "kev": bool(kev), "epss": Decimal(str(float(epss)))}))

    def put_explanation(self, key: str, body: dict) -> None:
        self._write()
        adv, model = self._expl(key)
        self.items.write(Put(keys.explanation_key(adv, model),
                             {"advisory_id": adv, "model": model, "body": json.dumps(body),
                              "created_at": iso(self.clock())}))

    def sync_state(self) -> ItemSyncState:
        """The sync job's high-water marks, kept in the table (SyncState's interface)."""
        self._write()
        return ItemSyncState(self.items)

    # reads (any authenticated scope) --------------------------------------------------------------------------------
    def _from_item(self, item: dict, affected: list[Affected], head: dict | None = None) -> Advisory:
        return Advisory(item["id"], json.loads(item["aliases"]), item["summary"], affected, item["severity"],
                        item["source"], item["license"], item["attribution"], item["verification"],
                        (head or {}).get("details", ""), item["modified"],
                        json.loads((head or {}).get("references", "[]")))

    def by_package(self, eco: str, name: str) -> list[Advisory]:
        """Every advisory naming this package; each carries only this package's affected entries (no details or
        references: those are on the head, see `get`)."""
        self._read()
        e, n = _pkg(eco, name)
        out, start = [], None
        while True:
            page = self.items.query("advisories", f"PKG#{e}#{n}", start=start)
            out += [self._from_item(it, self._affected(it)) for it in page.items]
            if page.next is None:
                return out
            start = page.next

    def get(self, advisory_id: str) -> Advisory | None:
        """By id or any alias, case-insensitive; the full advisory (every package)."""
        self._read()
        try:
            kid = _kid(advisory_id)
        except ValueError:
            return None
        head = self.items.get(keys.advisory_head_key(kid))
        if head is None:
            hit = self.items.query("advisories", f"ALIAS#{kid}", limit=1).items
            head = self.items.get(keys.advisory_head_key(hit[0]["advisory_id"])) if hit else None
        if head is None:
            return None
        hid = _kid(head["id"])
        pkgs = [keys.advisory_package_key(e, n, hid) for e, n in json.loads(head["packages"])]
        affected = []
        for i in range(0, len(pkgs), 100):
            for it in self.items.transact_get(pkgs[i:i + 100]):
                if it is not None:
                    affected += self._affected(it)
        return self._from_item(head, affected, head)

    def get_explanation(self, key: str) -> dict | None:
        self._read()
        adv, model = self._expl(key)
        it = self.items.get(keys.explanation_key(adv, model))
        return json.loads(it["body"]) if it else None

    @staticmethod
    def _expl(key) -> tuple[str, str]:
        if not isinstance(key, str) or key.count("#") != 1:
            raise ValueError("explanation key is '<advisory>#<model>'")
        adv, model = key.split("#")
        if not model:
            raise ValueError("explanation key is '<advisory>#<model>'")
        return _kid(adv), model

    # feed -----------------------------------------------------------------------------------------------------------
    def feed(self, since_cursor: str | None, limit: int, ecosystem=None, severity_min=None) -> tuple[list[dict], str]:
        """(heads after the cursor, oldest first; next cursor). No cursor: the newest `limit` heads, and a cursor
        after them (as the file VulnStore's MCP `advisories_latest`)."""
        self._read()
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_FEED_LIMIT:
            raise ValueError(f"limit must be 1..{MAX_FEED_LIMIT}")
        eco = _norm_eco(ecosystem) if ecosystem else None
        sev = severity_rank(severity_min) if severity_min is not None else None

        def match(h):
            return (eco is None or eco in json.loads(h["ecosystems"])) and (sev is None or _rank(h["severity"]) >= sev)

        today = iso(self.clock())[:10]
        if since_cursor is None:
            heads, state = self._newest(limit, match, today)
        else:
            heads, state = self._forward(decode_cursor(since_cursor), limit, match, today)
        return self._briefs(heads), encode_cursor(state)

    def _shard(self, day: str, shard: int, after: str | None, forward: bool):
        start = None
        while True:
            page = self.items.query("advisories", keys.feed_index_pk(day, shard), index="GSI1", forward=forward,
                                    sk_between=(after, SK_TOP) if after else None, limit=_PAGE, start=start)
            for it in page.items:
                if it["GSI1SK"] != after:
                    yield it
            if page.next is None:
                return
            start = page.next

    def _forward(self, state: dict, limit: int, match, today: str):
        day, last, out, scanned = state["day"], dict(state["last"]), [], 0
        while day <= today:
            merged = heapq.merge(*(self._shard(day, s, last.get(str(s)), True) for s in range(SHARDS)),
                                 key=lambda h: h["GSI1SK"])
            full = False
            for h in merged:
                if len(out) >= limit or scanned >= MAX_SCAN:
                    full = True
                    break
                scanned += 1
                last[h["GSI1PK"].rsplit("#", 1)[1]] = h["GSI1SK"]
                if match(h):
                    out.append(h)
            if full or not self._closed(day):
                break
            nxt = self._next_day(day, today)
            if nxt is None:
                break
            day, last = nxt, {}
        return out, {"day": day, "last": last}

    def _newest(self, limit: int, match, today: str):
        out, scanned, first_day, first_seen = [], 0, None, []
        for day in self._days_desc(today):
            first_day = first_day or day
            merged = heapq.merge(*(self._shard(day, s, None, False) for s in range(SHARDS)),
                                 key=lambda h: h["GSI1SK"], reverse=True)
            full = False
            for h in merged:
                if len(out) >= limit or scanned >= MAX_SCAN:
                    full = True
                    break
                scanned += 1
                if day == first_day:
                    first_seen.append(h)
                if match(h):
                    out.append(h)
            if full:
                break
        out.reverse()
        if first_day is None:
            return out, {"day": today, "last": {}}
        # Every head of first_day newer than the oldest one examined was examined: a shard with nothing examined
        # resumes after that oldest one, the others after their newest examined head.
        last = {}
        if first_seen:
            floor = first_seen[-1]["GSI1SK"]
            last = {str(s): floor for s in range(SHARDS)}
            for h in reversed(first_seen):
                last[h["GSI1PK"].rsplit("#", 1)[1]] = h["GSI1SK"]
        return out, {"day": first_day, "last": last}

    def _closed(self, day: str) -> bool:
        end = dt.datetime.fromisoformat(day).replace(tzinfo=dt.timezone.utc) + dt.timedelta(days=1)
        return self.clock() >= end + DAY_GRACE

    def _next_day(self, day: str, today: str) -> str | None:
        page = self.items.query("advisories", keys.FEED_DAYS_PARTITION, sk_between=(f"DAY#{day}", "DAY#9999"),
                                limit=2)
        later = [it["day"] for it in page.items if it["day"] > day]
        return later[0] if later and later[0] <= today else None

    def _days_desc(self, today: str):
        start = None
        while True:
            page = self.items.query("advisories", keys.FEED_DAYS_PARTITION, sk_le=f"DAY#{today}", forward=False,
                                    limit=_PAGE, start=start)
            for it in page.items:
                yield it["day"]
            if page.next is None:
                return
            start = page.next

    def _briefs(self, heads: list[dict]) -> list[dict]:
        cves = {h["id"]: [c for c in [_kid(h["id"]), *json.loads(h["alias_keys"])] if c.startswith("CVE-")]
                for h in heads}
        wanted = sorted({c for cs in cves.values() for c in cs})
        enr = {}
        for i in range(0, len(wanted), 100):
            for c, it in zip(wanted[i:i + 100], self.items.transact_get(
                    [keys.enrichment_key(c) for c in wanted[i:i + 100]])):
                if it is not None:
                    enr[c] = it
        out = []
        for h in heads:
            hits = [enr[c] for c in cves[h["id"]] if c in enr]
            out.append({"id": h["id"], "aliases": json.loads(h["aliases"]), "summary": h["summary"],
                        "severity": h["severity"], "ecosystems": json.loads(h["ecosystems"]),
                        "packages": sorted({n for _, n in json.loads(h["packages"])}),
                        "modified": h["modified"] or None, "ingest_ts": h["ingest_ts"],
                        "kev": any(bool(x["kev"]) for x in hits),
                        "epss": max([float(x["epss"]) for x in hits] or [0.0])})
        return out

    # fan-out (system only) ------------------------------------------------------------------------------------------
    def affected_tenants(self, eco: str, name: str) -> list[tuple[str, str]]:
        """(tenant_id, project_id) of every project whose inventory names this package (main GSI1 `DEP#`); the name is
        normalised as the inventory writer normalises it (vulndb.models.package_key)."""
        self._write()
        if not all(isinstance(x, str) and x for x in (eco, name)):
            raise ValueError("bad package")
        eco, name = _pkg(eco, name)
        out, start = set(), None
        while True:
            page = self.items.query("main", keys.dependency_index_pk(eco, name), index="GSI1", start=start)
            out |= {(it["tenant_id"], it["project_id"]) for it in page.items}
            if page.next is None:
                return sorted(out)
            start = page.next


class ItemSyncState(SyncState):
    """SyncState (high-water marks per source/ecosystem) kept in one advisories item instead of a local JSON file, so
    a Lambda or CodeBuild re-run resumes where the last one stopped. One writer (the sync job)."""

    def __init__(self, items: ItemStore):
        self.items, self.path = items, None
        it = items.get(keys.SYNC_STATE_KEY)
        self.data = json.loads(it["data"]) if it else {}

    def _flush(self):
        self.items.write(Put(keys.SYNC_STATE_KEY, {"data": json.dumps(self.data, sort_keys=True)}))


class RateLimitedWrites:
    """An ItemStore whose writes are throttled to `per_second` items (a transaction counts each action), bursting up to
    one second's worth. The sync writer runs on this so a bulk import cannot throttle the table or its feed GSI."""

    def __init__(self, items: ItemStore, per_second: float = 50, *, monotonic=time.monotonic, sleep=time.sleep):
        if per_second <= 0:
            raise ValueError("per_second must be positive")
        self._items, self.rate, self._mono, self._sleep = items, float(per_second), monotonic, sleep
        self._tokens, self._t, self.written = self.rate, monotonic(), 0
        self._lock = threading.Lock()

    def _take(self, n: int) -> None:
        with self._lock:
            for _ in range(n):
                now = self._mono()
                self._tokens = min(self.rate, self._tokens + (now - self._t) * self.rate)
                self._t = now
                if self._tokens < 1:
                    self._sleep((1 - self._tokens) / self.rate)
                    now = self._mono()
                    self._tokens = min(self.rate, self._tokens + (now - self._t) * self.rate)
                    self._t = now
                self._tokens -= 1
                self.written += 1

    def write(self, action) -> None:
        self._take(1)
        return self._items.write(action)

    def transact(self, actions: list, token: str | None = None) -> None:
        self._take(len(actions))
        return self._items.transact(actions, token)

    def __getattr__(self, name):
        return getattr(self._items, name)
