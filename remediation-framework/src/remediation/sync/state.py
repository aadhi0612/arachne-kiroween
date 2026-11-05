"""High-water marks per source/ecosystem. Written atomically and only AFTER data for that unit was durably merged."""
from __future__ import annotations
import json, os, tempfile, datetime as dt
from pathlib import Path


class SyncState:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {}

    def get(self, *keys, default=None):
        d = self.data
        for k in keys:
            if not isinstance(d, dict) or k not in d: return default
            d = d[k]
        return d

    def set(self, *keys_and_value):
        *keys, value = keys_and_value; d = self.data
        for k in keys[:-1]: d = d.setdefault(k, {})
        d[keys[-1]] = value
        self._flush()

    def _flush(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w") as f: json.dump(self.data, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    def mark_ok(self, source: str, now: dt.datetime | None = None):
        self.set(source, "last_success", (now or dt.datetime.now(dt.timezone.utc)).isoformat())


def staleness(last_success_iso: str | None, max_hours: float, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    if not last_success_iso: return {"stale": True, "age_hours": None, "last_success": None}
    age = (now - dt.datetime.fromisoformat(last_success_iso)).total_seconds() / 3600
    return {"stale": age > max_hours, "age_hours": round(age, 2), "last_success": last_success_iso}
