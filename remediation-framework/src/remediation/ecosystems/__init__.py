from pathlib import Path
from .base import Ecosystem, Dep, TestReport
from .pip import PipEcosystem
from .npm import NpmEcosystem
from .stubs import MavenEcosystem, RustEcosystem, PhpEcosystem

REGISTRY = {e.name: e for e in (PipEcosystem(), NpmEcosystem(), MavenEcosystem(), RustEcosystem(), PhpEcosystem())}


def detect(repo: Path) -> Ecosystem | None:
    for e in REGISTRY.values():
        if e.maturity == "stable" and e.detect(Path(repo)):
            return e
    return None

__all__ = ["Ecosystem", "Dep", "TestReport", "PipEcosystem", "NpmEcosystem", "REGISTRY", "detect"]
