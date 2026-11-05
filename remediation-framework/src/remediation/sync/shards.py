"""Synced advisory storage: JSONL shards per source+ecosystem, atomic replace, last-good data survives failures."""
from __future__ import annotations
import json, os, tempfile
from pathlib import Path
from ..vulndb.models import Advisory
from . import licenses


def _path(root: Path, source: str, ecosystem: str) -> Path:
    return Path(root) / source / f"{ecosystem.replace('/', '_')}.jsonl"


def read(root: Path, source: str, ecosystem: str) -> dict[str, dict]:
    p = _path(root, source, ecosystem)
    if not p.exists(): return {}
    out = {}
    for line in p.read_text().splitlines():
        if line.strip():
            r = json.loads(line); out[r["id"]] = r
    return out


def merge(root: Path, source: str, ecosystem: str, upserts: list[dict], removals: set[str] = frozenset()) -> int:
    """Merge into the shard and atomically replace it. Returns shard size. Nothing is written if this raises earlier."""
    cur = read(root, source, ecosystem)
    for r in upserts: cur[r["id"]] = r
    for i in removals: cur.pop(i, None)
    p = _path(root, source, ecosystem); p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        for r in cur.values(): f.write(json.dumps(r, separators=(",", ":")) + "\n")
    os.replace(tmp, p)
    return len(cur)


def iter_shards(root: Path):
    for p in sorted(Path(root).glob("*/*.jsonl")):
        for line in p.read_text().splitlines():
            if not line.strip(): continue
            r = json.loads(line); lic = licenses.admit(r["id"])
            if lic: yield Advisory.from_osv(r, p.parent.name, lic[0], lic[1], "synced")
