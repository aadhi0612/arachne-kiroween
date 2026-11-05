from pathlib import Path
from .base import Ecosystem, Dep, TestReport
from .pip import PipEcosystem
from .npm import NpmEcosystem
from .meteor import MeteorEcosystem
from .yarn import YarnEcosystem
from .poetry import PoetryEcosystem
from .others import MavenEcosystem, GoEcosystem, CargoEcosystem, ComposerEcosystem, BundlerEcosystem, NuGetEcosystem

REGISTRY = {e.name: e for e in (PoetryEcosystem(), PipEcosystem(), MeteorEcosystem(), YarnEcosystem(), NpmEcosystem(), MavenEcosystem(), GoEcosystem(), CargoEcosystem(), ComposerEcosystem(), BundlerEcosystem(), NuGetEcosystem())}


def detect(repo: Path) -> Ecosystem | None:
    """First matching adapter. Non-stable adapters are returned too: their gates report UNVERIFIABLE when the toolchain is absent."""
    for e in REGISTRY.values():
        if e.detect(Path(repo)):
            return e
    return None

TIER3 = {"Pub": ("pubspec.yaml",), "SwiftURL": ("Package.swift",), "Hex": ("mix.exs", "rebar.config"), "GitHub Actions": (".github/workflows",)}


def detect_only(repo: Path) -> list[dict]:
    """Tier 3: ecosystems OSV/GHSA cover but for which we only DETECT. No resolver, patcher or gates."""
    repo = Path(repo)
    return [{"ecosystem": eco, "manifest": m, "tier": 3, "note": "detected only; no remediation support"}
            for eco, ms in TIER3.items() for m in ms if (repo / m).exists()]


__all__ = ["Ecosystem", "Dep", "TestReport", "PipEcosystem", "NpmEcosystem", "MeteorEcosystem", "YarnEcosystem", "PoetryEcosystem", "REGISTRY", "detect"]
