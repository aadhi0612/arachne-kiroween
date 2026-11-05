"""Layout of enterprise-security-kb/: languages/<lang>/{packs,golden,fixtures,STATUS.md}, vulndb/ (shared feeds), policy/."""
from __future__ import annotations
from pathlib import Path

LANG_OF_ECOSYSTEM = {"pip": "python", "npm": "javascript", "meteor": "javascript", "maven": "java", "go": "go",
                     "cargo": "rust", "composer": "php", "bundler": "ruby", "nuget": "dotnet"}
LANG_OF_OSV = {"PyPI": "python", "npm": "javascript", "Maven": "java", "Go": "go", "crates.io": "rust",
               "Packagist": "php", "RubyGems": "ruby", "NuGet": "dotnet"}


def language_dirs(kb: Path) -> list[Path]:
    return sorted(p for p in (Path(kb) / "languages").iterdir() if p.is_dir())


def repo_dirs(kb: Path) -> dict[str, Path]:
    """name -> path for every seeded fixture repo across languages."""
    out = {}
    for l in language_dirs(kb):
        d = l / "fixtures" / "repos"
        if d.is_dir():
            out.update({p.name: p for p in sorted(d.iterdir()) if p.is_dir()})
    return out


class Repos:
    """`REPOS / 'py-yamlish'` style lookup used by tests."""
    def __init__(self, kb): self.kb = Path(kb)
    def __truediv__(self, name): return repo_dirs(self.kb)[name]
