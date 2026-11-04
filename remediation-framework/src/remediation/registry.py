"""Package registry metadata (version list, publish time, provenance). Pluggable; mirror is the sandbox-safe one."""
from __future__ import annotations
import datetime as dt
from dataclasses import dataclass
from typing import Optional, Protocol
import httpx


@dataclass
class VersionInfo:
    version: str
    published_at: Optional[dt.datetime]
    provenance: bool = False
    yanked: bool = False


class RegistryClient(Protocol):
    def versions(self, ecosystem: str, name: str) -> list[VersionInfo]: ...


def _ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


class MirrorMetaClient:
    def __init__(self, base_url: str, client: httpx.Client | None = None):
        self.base, self.c = base_url.rstrip("/"), client or httpx.Client(timeout=10)

    def versions(self, ecosystem, name):
        eco = {"PyPI": "pypi", "npm": "npm"}[ecosystem]
        r = self.c.get(f"{self.base}/meta/{eco}/{name}")
        if r.status_code == 404: return []
        r.raise_for_status()
        return [VersionInfo(v["version"], _ts(v["published_at"]), v.get("provenance", False)) for v in r.json()["versions"]]


class PyPIJsonClient:
    def __init__(self, base="https://pypi.org", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/pypi/{name}/json"); r.raise_for_status()
        out = []
        for ver, files in r.json()["releases"].items():
            if not files: continue
            out.append(VersionInfo(ver, min(_ts(f["upload_time_iso_8601"]) for f in files),
                                   any(f.get("provenance") for f in files), all(f.get("yanked") for f in files)))
        return out


class NpmRegistryClient:
    def __init__(self, base="https://registry.npmjs.org", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/{name}"); r.raise_for_status()
        d = r.json(); out = []
        for ver, meta in d.get("versions", {}).items():
            out.append(VersionInfo(ver, _ts(d.get("time", {}).get(ver)), bool(meta.get("dist", {}).get("attestations")),
                                   bool(meta.get("deprecated"))))
        return out
