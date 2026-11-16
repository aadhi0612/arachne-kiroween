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


# ---- registries for the other ecosystems (response shapes: Maven repo layout, Go proxy, crates.io, Packagist p2, RubyGems, NuGet flat container)
class MavenMetadataClient:
    def __init__(self, base="https://repo1.maven.org/maven2", client=None):
        self.base, self.c = base.rstrip("/"), client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        from defusedxml import ElementTree as ET
        g, a = name.split(":")
        r = self.c.get(f"{self.base}/{g.replace('.', '/')}/{a}/maven-metadata.xml")
        if r.status_code == 404: return []
        r.raise_for_status()
        # Maven metadata carries no publish time: cooldown cannot be enforced for Maven (recorded in the plan notes)
        return [VersionInfo(v.text, None) for v in ET.fromstring(r.text).iter("version")]


class GoProxyClient:
    def __init__(self, base="https://proxy.golang.org", client=None, info_limit=30):
        self.base, self.c, self.lim = base.rstrip("/"), client or httpx.Client(timeout=15), info_limit

    @staticmethod
    def escape(mod): return "".join("!" + ch.lower() if ch.isupper() else ch for ch in mod)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/{self.escape(name)}/@v/list"); r.raise_for_status()
        vs = [v for v in r.text.split() if v]; out = []
        for i, v in enumerate(vs):
            t = None
            if i >= len(vs) - self.lim:
                ir = self.c.get(f"{self.base}/{self.escape(name)}/@v/{v}.info")
                if ir.status_code == 200: t = _ts(ir.json().get("Time"))
            out.append(VersionInfo(v, t))
        return out


class CratesClient:
    def __init__(self, base="https://crates.io", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15, headers={"User-Agent": "remediation-platform"})

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/api/v1/crates/{name}"); r.raise_for_status()
        return [VersionInfo(v["num"], _ts(v["created_at"]), False, bool(v.get("yanked"))) for v in r.json()["versions"]]


class PackagistClient:
    def __init__(self, base="https://repo.packagist.org", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/p2/{name}.json"); r.raise_for_status()
        return [VersionInfo(v["version"].lstrip("v"), _ts(v.get("time"))) for v in r.json()["packages"].get(name, []) if not v["version"].startswith("dev-")]


class RubyGemsClient:
    def __init__(self, base="https://rubygems.org", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/api/v1/versions/{name}.json"); r.raise_for_status()
        return [VersionInfo(v["number"], _ts(v.get("created_at")), bool(v.get("metadata", {}).get("rubygems_mfa_required")), False)
                for v in r.json() if not v.get("prerelease")]


class NuGetClient:
    def __init__(self, base="https://api.nuget.org", client=None):
        self.base, self.c = base, client or httpx.Client(timeout=15)

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/v3-flatcontainer/{name.lower()}/index.json"); r.raise_for_status()
        return [VersionInfo(v, None) for v in r.json()["versions"]]       # flat container has no publish times


class PubDevClient:
    def __init__(self, base="https://pub.dev", client=None):
        self.base, self.c = base.rstrip("/"), client or httpx.Client(timeout=15, headers={"Accept": "application/vnd.pub.v2+json"})

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/api/packages/{name}")
        if r.status_code == 404: return []
        r.raise_for_status()
        return [VersionInfo(v["version"], _ts(v.get("published")), False, bool(v.get("retracted"))) for v in r.json().get("versions", [])]


class HexClient:
    def __init__(self, base="https://hex.pm", client=None):
        self.base, self.c = base.rstrip("/"), client or httpx.Client(timeout=15, headers={"User-Agent": "remediation-platform"})

    def versions(self, ecosystem, name):
        r = self.c.get(f"{self.base}/api/packages/{name}")
        if r.status_code == 404: return []
        r.raise_for_status()
        return [VersionInfo(v["version"], _ts(v.get("inserted_at")), False, False) for v in r.json().get("releases", [])]


def registry_for(osv_ecosystem: str, **bases):
    return {"PyPI": PyPIJsonClient, "npm": NpmRegistryClient, "Maven": MavenMetadataClient, "Go": GoProxyClient, "crates.io": CratesClient,
            "Packagist": PackagistClient, "RubyGems": RubyGemsClient, "NuGet": NuGetClient,
            "Pub": PubDevClient, "Hex": HexClient}[osv_ecosystem](**bases)


class MultiRegistry:
    """Dispatch by OSV ecosystem name; clients are built lazily with optional per-ecosystem base URLs."""
    def __init__(self, bases: dict | None = None, clients: dict | None = None):
        self.bases, self.clients = bases or {}, dict(clients or {})

    def versions(self, ecosystem, name):
        if ecosystem not in self.clients:
            self.clients[ecosystem] = registry_for(ecosystem, **({"base": self.bases[ecosystem]} if ecosystem in self.bases else {}))
        return self.clients[ecosystem].versions(ecosystem, name)
