"""The S3 advisory feed: object layout shared by the daily writer (sync/advisory_feed.py) and the runtime reader.

Layout (bucket root):
  manifest.json                         small; written LAST by a sync, so a half-finished sync is never visible
  versions/<version>/osv/<Eco>.jsonl.gz  licence-filtered OSV records, one per line
  versions/<version>/kev.json.gz         ["CVE-...", ...]
  versions/<version>/epss.json.gz        {"CVE-...": 0.97, ...}
  versions/<version>/news.json.gz        {fetched_at, kev_recent, kev_vendors_30d, advisories} (sync/news_feed.py; optional)
Every version directory the manifest points into is complete for what it references (a source that did not change, or
failed, is copied forward), so expiring old versions after N days never removes a shard a live manifest names.

The reader (`AdvisoryFeed`) keeps the last data it loaded in memory, re-checks only manifest.json every `ttl` seconds,
reloads the shards only when the manifest's version changed, and on ANY error keeps serving what it already has.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field

from .models import Advisory

log = logging.getLogger("remediation.vulndb.feed")
MANIFEST_KEY = "manifest.json"
SCHEMA = 1
DEFAULT_TTL = 3600.0
RETRY_AFTER = 60.0           # after a failed refresh: look again sooner than the TTL


def osv_key(version: str, ecosystem: str) -> str:
    return f"versions/{version}/osv/{ecosystem.replace('/', '_')}.jsonl.gz"


def feed_key(version: str, name: str) -> str:
    return f"versions/{version}/{name}.json.gz"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class S3Objects:
    """The few S3 calls the feed needs, over a boto3 S3 client (tests pass a fake client)."""
    def __init__(self, client, bucket: str):
        self.client, self.bucket = client, bucket

    @staticmethod
    def _missing(e: Exception) -> bool:
        code = str(getattr(e, "response", {}).get("Error", {}).get("Code", ""))
        return code in {"NoSuchKey", "404", "NotFound"}

    def get(self, key: str) -> bytes | None:
        try:
            return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
        except Exception as e:
            if self._missing(e):
                return None
            raise

    def put(self, key: str, body: bytes, content_type: str = "application/octet-stream") -> None:
        self.client.put_object(Bucket=self.bucket, Key=key, Body=body, ContentType=content_type)

    def copy(self, src: str, dst: str) -> None:
        self.client.copy_object(Bucket=self.bucket, Key=dst, CopySource={"Bucket": self.bucket, "Key": src})


@dataclass
class FeedData:
    version: str
    fetched_at: str
    advisories: list[Advisory] = field(default_factory=list)
    kev: set[str] = field(default_factory=set)
    epss: dict[str, float] = field(default_factory=dict)
    news: dict | None = None       # allowlisted news document; None when no usable news shard


class FeedReader:
    def __init__(self, objects: S3Objects):
        self.objects = objects

    def manifest(self) -> dict | None:
        """The current manifest, None when no sync has ever completed. Raises when S3 cannot be read."""
        raw = self.objects.get(MANIFEST_KEY)
        if raw is None:
            return None
        m = json.loads(raw)
        if not isinstance(m, dict) or m.get("schema") != SCHEMA or not m.get("version"):
            raise ValueError("unrecognised advisory manifest")
        return m

    def _shard(self, name: str, meta: dict) -> bytes:
        raw = self.objects.get(meta["key"])
        if raw is None:
            raise FileNotFoundError(f"shard {name} missing: {meta['key']}")
        if sha256(raw) != meta.get("sha256"):
            raise ValueError(f"shard {name} fails its sha256")
        return gzip.decompress(raw)

    def load(self, manifest: dict) -> FeedData:
        from ..sync import licenses
        shards = manifest.get("shards") or {}
        data = FeedData(manifest["version"], manifest.get("fetched_at", ""))
        epss: dict = {}
        for name, meta in sorted(shards.items()):
            if name == "news":                    # optional: a bad news shard must never cost the advisories
                try:
                    from ..sync import news_feed
                    data.news = news_feed.sanitize(json.loads(self._shard(name, meta)))
                except Exception as e:
                    log.warning("news shard ignored: %s", e)
                continue
            body = self._shard(name, meta)
            if name.startswith("osv:"):
                for line in body.decode().splitlines():
                    if not line.strip():
                        continue
                    r = json.loads(line)
                    lic = licenses.admit(r.get("id", ""))          # re-gated on read: the bucket is not trusted blindly
                    if lic:
                        data.advisories.append(Advisory.from_osv(r, "osv-bulk", lic[0], lic[1], "synced"))
            elif name == "kev":
                data.kev = set(json.loads(body))
            elif name == "epss":
                epss = json.loads(body)
        wanted = {x for a in data.advisories for x in [a.id, *a.aliases] if x.startswith("CVE-")}   # only scores we can use
        data.epss = {k: float(v) for k, v in epss.items() if k in wanted}
        return data


class AdvisoryFeed:
    """Refresh policy over a FeedReader. `refresh()` is called by VulnStore when `due()`; one thread refreshes at a
    time and the others keep using the data already loaded."""
    def __init__(self, reader: FeedReader, ttl: float = DEFAULT_TTL, clock=time.monotonic):
        self.reader, self.ttl, self.clock = reader, float(ttl), clock
        self.data: FeedData | None = None
        self.manifest: dict | None = None
        self.error: str | None = None
        self._next = self._info_next = 0.0
        self._lock = threading.Lock()

    def due(self) -> bool:
        return self.clock() >= self._next

    def refresh(self) -> bool:
        """Re-check the manifest; reload shards only when its version changed. True when new data was loaded.
        Any failure leaves the previous data in place and is retried after RETRY_AFTER."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            try:
                m = self.reader.manifest()
                self.manifest = m or self.manifest
                if m is None or (self.data and self.data.version == m["version"]):
                    self.error, self._next = None, self.clock() + self.ttl
                    return False
                self.data = self.reader.load(m)
                self.error, self._next = None, self.clock() + self.ttl
                return True
            except Exception as e:      # S3 down, corrupt shard, bad manifest: keep serving the last loaded data
                self.error = f"{type(e).__name__}: {e}"[:300]
                self._next = self.clock() + min(RETRY_AFTER, self.ttl)
                log.warning("advisory feed refresh failed: %s", self.error)
                return False
        finally:
            self._lock.release()

    def info(self) -> dict:
        """What the UI banner needs: manifest facts only, never the shards."""
        if self.clock() >= self._info_next:           # the banner must not depend on anything having used the store
            self._info_next = self.clock() + min(RETRY_AFTER, self.ttl) if self.manifest is None else self.clock() + self.ttl
            try:
                self.manifest = self.reader.manifest() or self.manifest
            except Exception as e:
                self.error = f"{type(e).__name__}: {e}"[:300]
        m = self.manifest
        out = {"enabled": True, "version": m and m.get("version"), "fetched_at": m and m.get("fetched_at"),
               "loaded_version": self.data.version if self.data else None, "error": self.error}
        if m:
            out["counts"] = m.get("counts") or {}
        return out


def feed_from_env(env, client=None) -> AdvisoryFeed | None:
    """ADVISORY_BUCKET set -> the S3 feed (TTL ADVISORY_REFRESH_SECONDS, default 1h); unset -> None (bundled set only)."""
    bucket = (env.get("ADVISORY_BUCKET") or "").strip()
    if not bucket:
        return None
    if client is None:
        from ..aws import s3_reader_client
        client = s3_reader_client()
    try:
        ttl = float(env.get("ADVISORY_REFRESH_SECONDS") or DEFAULT_TTL)
    except ValueError:
        ttl = DEFAULT_TTL
    return AdvisoryFeed(FeedReader(S3Objects(client, bucket)), ttl=max(ttl, 1.0))
