"""Knowledge packs: Agent-Skills-style folders (SKILL.md + data.yaml). Loaded read-only, trusted content."""
from __future__ import annotations
import yaml
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Pack:
    name: str
    skill_md: str
    data: dict

    def breaking_notes(self, package: str, version: str) -> dict | None:
        return (self.data.get("breaking_changes", {}).get(package, {}) or {}).get(version)

    def context_for(self, package: str, version: str) -> str:
        parts = [f"[PACK {self.name}] run tests with: {self.data.get('test_command')}"]
        parts.append(f"[PACK] override mechanics: {self.data.get('override_mechanics')}")
        n = self.breaking_notes(package, version)
        if n:
            parts.append(f"[PACK] breaking change {package}@{version}: {n['note']}")
            for rw in n.get("rewrites", []):
                parts.append(f"[PACK] REWRITE {rw['pattern']} => {rw['replacement']}")
        return "\n".join(parts)


def load_pack(kb: Path, name: str) -> Pack | None:
    """kb/languages/<lang>/packs/<name>/ - looked up across languages by pack name (pip, npm, meteor, ...)."""
    d = next((p for p in sorted(Path(kb).glob(f"languages/*/packs/{name}")) if (p / "SKILL.md").exists()), None)
    if d is None: return None
    return Pack(name, (d / "SKILL.md").read_text(), yaml.safe_load((d / "data.yaml").read_text()))


def export_okf(pack: Pack) -> dict:
    """Optional exporter to a generic knowledge-record shape (Open Knowledge Format is v0.1 and not built around)."""
    return {"format": "okf-like-export/0", "pack": pack.name, "records": [
        {"subject": f"{p}@{v}", "type": "breaking_change", "text": n["note"]}
        for p, vs in pack.data.get("breaking_changes", {}).items() for v, n in vs.items()]}
