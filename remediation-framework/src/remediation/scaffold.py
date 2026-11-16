"""New-project scaffolding: the basic setup of a project that has no repository yet, and nothing else.

`scaffold(language, packages, project_name)` returns `{path: text}`: the language's dependency manifest with the
requested packages pinned, a README.md that says what is pinned and why, a .gitignore. It never writes application
code, never stores anything and never pushes anywhere.

Versions: a package given without a version is resolved to the newest release that no known advisory affects, using
the same version comparison (`versions`) and advisory store (`VulnStore.lookup`) as the remediation resolver, plus the
resolver's default supply-chain cooldown. Without version data (no registry, a lookup error, an unknown package, no
advisory store) the package is left UNPINNED in the manifest and the README says so; a version is never invented.

One generator per ecosystem lives in LANGUAGES, keyed by the knowledge-base language directory
(enterprise-security-kb/languages/<key>), so a language is offered exactly when the KB has a pack for it. Everything
here is pure and deterministic: the same inputs and the same version data give byte-identical output (no clock, no
randomness in the files).
"""
from __future__ import annotations

import datetime as dt
import json
import re
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Callable
from xml.sax.saxutils import escape as _xml

from . import versions as V

MAX_PACKAGES = 50
MAX_VERSION_LEN = 64
MAX_PROJECT_NAME = 100
COOLDOWN_DAYS = 7            # same default as resolver.Policy.cooldown_days
MAX_CANDIDATES = 200         # newest releases examined per package (resolver.Policy.max_versions_considered)
FETCH_WORKERS = 8
FETCH_BUDGET_S = 20.0       # total time for all registry lookups; what is not answered by then is left unpinned

# KB language directories that are not project languages: nothing to scaffold.
NOT_SCAFFOLDABLE = {"github-actions": "a CI workflow format, not a project language"}


class ScaffoldError(ValueError):
    def __init__(self, code: str, detail: str, field: str | None = None, status: int = 422, **extra):
        super().__init__(detail)
        self.code, self.detail, self.field, self.status, self.extra = code, detail, field, status, extra

    def body(self) -> dict:
        return {"error": self.code, "detail": self.detail, "field": self.field, **self.extra}


# ---------------------------------------------------------------- names, versions, project slug
_SEG = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_RES = {
    "PyPI": re.compile(rf"^{_SEG}$"),
    "npm": re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$"),
    "Maven": re.compile(rf"^{_SEG}:{_SEG}$"),
    "Go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]*\.[A-Za-z0-9._~-]*(?:/[A-Za-z0-9][A-Za-z0-9._~-]*)+$"),
    "crates.io": re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$"),
    "Packagist": re.compile(r"^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:[_.-]?[a-z0-9]+)*$"),
    "RubyGems": re.compile(rf"^{_SEG}$"),
    "NuGet": re.compile(rf"^{_SEG}$"),
    "Pub": re.compile(r"^[a-z][a-z0-9_]*$"),
    "Hex": re.compile(r"^[a-z][a-z0-9_]*$"),
    "SwiftURL": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9][A-Za-z0-9_.-]*$"),
}
_NAME_MAX = {"npm": 214, "crates.io": 64, "Go": 200, "Maven": 200, "Packagist": 128, "SwiftURL": 140}
_VER_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]*$")
# comparison scheme per ecosystem: Pub, Hex and Swift packages use semantic versions
_CMP_ECO = {"Pub": "npm", "Hex": "npm", "SwiftURL": "npm"}

NAME_HELP = {
    "PyPI": "letters, digits, '.', '_' and '-' (e.g. requests)",
    "npm": "lower-case letters, digits, '.', '_' and '-', optionally scoped (e.g. express or @types/node)",
    "Maven": "groupId:artifactId (e.g. org.slf4j:slf4j-api)",
    "Go": "a module path such as github.com/gin-gonic/gin",
    "crates.io": "a crate name (e.g. serde)",
    "Packagist": "vendor/package in lower case (e.g. monolog/monolog)",
    "RubyGems": "letters, digits, '.', '_' and '-' (e.g. rails)",
    "NuGet": "letters, digits, '.', '_' and '-' (e.g. Newtonsoft.Json)",
    "Pub": "lower-case letters, digits and '_' (e.g. http)",
    "Hex": "lower-case letters, digits and '_' (e.g. cowboy)",
    "SwiftURL": "GitHub owner/repository (e.g. apple/swift-argument-parser)",
}


def _norm(eco: str, name: str) -> str:
    from .vulndb.models import norm_name
    return norm_name(eco, name)


def check_name(eco: str, raw, i: int) -> str:
    where = f"packages[{i}]"
    if not isinstance(raw, str): raise ScaffoldError("invalid_package", f"{where}: the package name must be text.", "packages")
    name = raw.strip()
    if not name: raise ScaffoldError("invalid_package", f"{where}: the package name is empty.", "packages")
    if len(name) > _NAME_MAX.get(eco, 100):
        raise ScaffoldError("invalid_package", f"{where}: '{name[:30]}...' is too long.", "packages")
    bad = name.startswith("-") or ".." in name or "//" in name
    if bad or not _RES[eco].fullmatch(name):
        shown = name if len(name) <= 60 and name.isprintable() else name[:30] + "..."
        raise ScaffoldError("invalid_package", f"{where}: '{shown}' is not a valid package name for this language. "
                            f"Use {NAME_HELP[eco]}.", "packages")
    return name


def check_version(eco: str, raw, name: str) -> str | None:
    if raw is None or (isinstance(raw, str) and not raw.strip()): return None
    if not isinstance(raw, str): raise ScaffoldError("invalid_version", f"{name}: the version must be text.", "packages")
    v = raw.strip()
    if eco == "Go": v = v if v.startswith("v") else "v" + v
    if len(v) > MAX_VERSION_LEN or not _VER_RE.fullmatch(v):
        raise ScaffoldError("invalid_version", f"{name}: '{raw.strip()[:30]}' is not an exact version. "
                            "Give one release such as 1.2.3 (ranges, tags and URLs are not accepted).", "packages")
    try:
        V.parse(_CMP_ECO.get(eco, eco), v)
    except ValueError:
        raise ScaffoldError("invalid_version", f"{name}: '{v}' is not a valid version for this language.", "packages")
    return v


def slugify(raw) -> str:
    """A safe project slug: lower-case letters, digits and single hyphens, starts with a letter, at most 40 characters."""
    s = re.sub(r"[^a-z0-9]+", "-", str(raw or "").lower()).strip("-")[:40].strip("-")
    if not s: return "my-project"
    return s if s[0].isalpha() else ("p-" + s)[:40].strip("-")


# ---------------------------------------------------------------- packages and pins
@dataclass(frozen=True)
class Pkg:
    name: str
    version: str | None          # None = left unpinned
    why: str                     # one README sentence
    checked: bool = False        # the version was checked against the advisory store


@dataclass
class Plan:
    language: str
    project: str
    files: dict[str, str]
    notes: list[str] = field(default_factory=list)
    pins: list[Pkg] = field(default_factory=list)
    check: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"language": self.language, "project_name": self.project, "notes": list(self.notes),
                "files": [{"path": p, "content": c} for p, c in self.files.items()],
                "packages": [{"name": k.name, "version": k.version, "why": k.why} for k in self.pins],
                "vulnerability_check": self.check}


WHY_GIVEN = "Pinned to the exact version you asked for."
WHY_NEWEST = "Newest stable release with no known advisory at generation time (checked against Arachne's advisory data)."


def _unpinned(reason: str) -> str:
    return f"Left unpinned: {reason}"


def advisories(vulns, eco: str, name: str, version: str) -> list:
    """Advisories affecting name@version. Swift advisories may name a package by its URL, so those forms are tried too."""
    names = [name] + ([f"github.com/{name}", f"https://github.com/{name}"] if eco == "SwiftURL" else [])
    out, seen = [], set()
    for n in names:
        for m in vulns.lookup(eco, n, version):
            if m.advisory.id not in seen: seen.add(m.advisory.id); out.append(m)
    return out


def vulnerability_check(eco: str, pins: list[Pkg], vulns) -> dict:
    """Every advisory affecting each pinned version (id, severity, fixed versions), from the same advisory store the
    resolver uses. `checked` is False when there is no advisory store; a package whose lookup failed is `unchecked`
    and an unpinned one `unpinned`: neither is ever reported as clean."""
    rows, total = [], 0
    for p in sorted(pins, key=lambda k: k.name.lower()):
        row = {"name": p.name, "version": p.version, "status": "unpinned", "advisories": []}
        if p.version and vulns is None: row["status"] = "unchecked"
        elif p.version:
            try:
                hits = advisories(vulns, eco, p.name, p.version)
                row["advisories"] = [{"id": m.advisory.id, "severity": str(m.advisory.severity or "UNKNOWN").upper(),
                                      "fixed": sorted(set(m.fixed_versions), key=str), "summary": (m.advisory.summary or "")[:200]}
                                     for m in hits]
                row["status"] = "vulnerable" if hits else "clean"
                total += len(hits)
            except Exception:
                row["status"] = "unchecked"
        rows.append(row)
    return {"checked": vulns is not None and all(r["status"] in ("clean", "vulnerable", "unpinned") for r in rows),
            "total": total, "packages": rows}


def resolve_pin(eco: str, name: str, infos, vulns, now: dt.datetime) -> tuple[str | None, str]:
    """(version, why). Newest non-prerelease, non-yanked release that is past the cooldown and that no advisory
    affects; (None, reason) when nothing can be said."""
    ce = _CMP_ECO.get(eco, eco)
    cands = []
    for i in infos or []:
        try:
            if i.yanked or V.is_prerelease(ce, i.version): continue
            cands.append((V.parse(ce, i.version), i))
        except ValueError:
            continue
    if not cands: return None, "the registry returned no usable release for this name (check the spelling)."
    cands.sort(key=lambda t: t[0], reverse=True)
    skipped_adv = skipped_new = 0
    for _, i in cands[:MAX_CANDIDATES]:
        if i.published_at and (now - i.published_at).days < COOLDOWN_DAYS:
            skipped_new += 1; continue
        try:
            hit = advisories(vulns, eco, name, i.version)
        except Exception:                      # a failed lookup must never read as "safe"
            return None, "the advisory data could not be checked, so no version is claimed safe."
        if hit:
            skipped_adv += 1; continue
        why = WHY_NEWEST
        if skipped_adv: why += f" {skipped_adv} newer release(s) were skipped for known advisories."
        if skipped_new: why += f" {skipped_new} newer release(s) were skipped as published less than {COOLDOWN_DAYS} days ago."
        if i.published_at is None: why += " The registry gives no publish time, so the cooldown was not applied."
        return i.version, why
    return None, "every recent release is affected by a known advisory or too new; none is claimed safe."


def _fetch(registry, eco: str, name: str):
    try:
        return registry.versions(eco, name), None
    except Exception:                          # offline, unknown ecosystem, 404, timeout...
        return None, "no version data is available for this package right now."


def build_pins(eco: str, items: list[tuple[str, str | None]], registry, vulns, now) -> list[Pkg]:
    given_check = {}
    if vulns is not None:
        for n, v in items:
            if v:
                try: given_check[n] = [m.advisory.id for m in advisories(vulns, eco, n, v)]
                except Exception: given_check[n] = None
    want = [n for n, v in items if not v]
    fetched: dict[str, tuple] = {}
    if want and registry is not None and vulns is not None:
        ex = ThreadPoolExecutor(max_workers=min(FETCH_WORKERS, len(want)))
        futs = {n: ex.submit(_fetch, registry, eco, n) for n in want}
        wait(list(futs.values()), timeout=FETCH_BUDGET_S)
        ex.shutdown(wait=False, cancel_futures=True)
        for n, f in futs.items():
            fetched[n] = f.result() if f.done() else (None, "the registry did not answer in time.")
    out = []
    for n, v in items:
        if v:
            why = WHY_GIVEN
            ids = given_check.get(n, ())
            if vulns is not None and ids is None: why += " Could not check this version against advisories."
            elif ids: why += f" Warning: known advisories affect this version ({', '.join(sorted(ids)[:5])}); consider a newer release."
            out.append(Pkg(n, v, why, checked=vulns is not None and ids is not None)); continue
        if registry is None or vulns is None:
            out.append(Pkg(n, None, _unpinned("no version data source is configured."))); continue
        infos, err = fetched[n]
        if err:
            out.append(Pkg(n, None, _unpinned(err))); continue
        ver, why = resolve_pin(eco, n, infos, vulns, now)
        out.append(Pkg(n, ver, why if ver else _unpinned(why), checked=ver is not None))
    return out


# ---------------------------------------------------------------- per-language generators
@dataclass(frozen=True)
class Lang:
    key: str                 # KB language directory
    label: str
    eco: str                 # OSV ecosystem name
    manifest: str            # primary manifest file name ("{name}" = project slug)
    build: Callable[[str, list[Pkg]], dict[str, str]]
    gitignore: str
    install: str
    toolchain: str           # defaults the manifest assumes, said in the README
    notes: str = ""

    def manifest_for(self, slug: str) -> str: return self.manifest.replace("{name}", slug)


def _ident(slug: str, reserved=()) -> str:
    s = slug.replace("-", "_")
    if not s[0].isalpha() or s in reserved: s = "app_" + s
    return s


def _by_name(pkgs): return sorted(pkgs, key=lambda p: p.name.lower())


def _json(d) -> str: return json.dumps(d, indent=2, ensure_ascii=True) + "\n"


def py_build(slug, pkgs):
    lines = ["# Direct dependencies. Generated by Arachne; see README.md for why each one is pinned.\n"]
    for p in _by_name(pkgs): lines.append(f"{p.name}=={p.version}\n" if p.version else f"{p.name}\n")
    return {"requirements.txt": "".join(lines)}


def js_build(slug, pkgs):
    return {"package.json": _json({"name": slug, "version": "0.1.0", "private": True, "license": "UNLICENSED",
                                   "dependencies": {p.name: p.version or "*" for p in _by_name(pkgs)}})}


def go_build(slug, pkgs):
    pinned = [p for p in _by_name(pkgs) if p.version]
    t = f"module {slug}\n\ngo 1.22\n"
    if pinned: t += "\nrequire (\n" + "".join(f"\t{p.name} {p.version}\n" for p in pinned) + ")\n"
    loose = [p.name for p in _by_name(pkgs) if not p.version]
    if loose: t += "\n// Unpinned (no version data was available); add each with `go get <module>@latest`:\n" + \
                   "".join(f"//   {n}\n" for n in loose)
    return {"go.mod": t}


def rust_build(slug, pkgs):
    t = f'[package]\nname = "{slug}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n'
    t += "".join(f'{p.name} = "={p.version}"\n' if p.version else f'{p.name} = "*"\n' for p in _by_name(pkgs))
    return {"Cargo.toml": t}


def java_build(slug, pkgs):
    deps = []
    for p in _by_name(pkgs):
        g, a = p.name.split(":")
        if p.version:
            deps.append(f"    <dependency>\n      <groupId>{_xml(g)}</groupId>\n      <artifactId>{_xml(a)}</artifactId>\n"
                        f"      <version>{_xml(p.version)}</version>\n    </dependency>\n")
        else:
            deps.append(f"    <!-- unpinned (no version data was available), add a <version>: {_xml(p.name)} -->\n")
    body = "  <dependencies>\n" + "".join(deps) + "  </dependencies>\n" if deps else ""
    return {"pom.xml": '<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
            f"  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>{slug}</artifactId>\n"
            "  <version>0.1.0-SNAPSHOT</version>\n  <packaging>jar</packaging>\n  <properties>\n"
            "    <maven.compiler.release>17</maven.compiler.release>\n"
            "    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>\n  </properties>\n" + body + "</project>\n"}


def php_build(slug, pkgs):
    req = {"php": ">=8.1"}
    req.update({p.name: p.version or "*" for p in _by_name(pkgs)})
    return {"composer.json": _json({"name": f"example/{slug}", "description": f"{slug} project", "type": "project",
                                    "require": req})}


def ruby_build(slug, pkgs):
    t = "source 'https://rubygems.org'\n\n"
    t += "".join(f"gem '{p.name}', '= {p.version}'\n" if p.version else f"gem '{p.name}'\n" for p in _by_name(pkgs))
    return {"Gemfile": t}


def dotnet_build(slug, pkgs):
    refs = "".join(f'    <PackageReference Include="{_xml(p.name)}" Version="{_xml(p.version or "*")}" />\n' for p in _by_name(pkgs))
    group = f"  <ItemGroup>\n{refs}  </ItemGroup>\n" if refs else ""
    return {f"{slug}.csproj": '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n'
            "    <TargetFramework>net8.0</TargetFramework>\n    <Nullable>enable</Nullable>\n  </PropertyGroup>\n" + group + "</Project>\n"}


_DART_RESERVED = frozenset("abstract as assert async await break case catch class const continue covariant default deferred do dynamic "
                           "else enum export extends extension external factory false final finally for function get hide if implements "
                           "import in interface is late library mixin new null of on operator part required rethrow return set show static "
                           "super switch sync this throw true try typedef var void while with yield".split())


def dart_build(slug, pkgs):
    t = (f"name: {_ident(slug, _DART_RESERVED)}\ndescription: A new project.\nversion: 0.1.0\npublish_to: none\n\n"
         'environment:\n  sdk: ">=3.0.0 <4.0.0"\n')
    if pkgs: t += "\ndependencies:\n" + "".join(f"  {p.name}: {p.version or 'any'}\n" for p in _by_name(pkgs))
    return {"pubspec.yaml": t}


def swift_build(slug, pkgs):
    target = "".join(w.capitalize() for w in slug.split("-")) or "App"
    if not target[0].isalpha(): target = "P" + target
    pinned = [p for p in _by_name(pkgs) if p.version]
    loose = [p.name for p in _by_name(pkgs) if not p.version]
    deps = "".join(f'        .package(url: "https://github.com/{p.name}.git", exact: "{p.version}"),\n' for p in pinned)
    c = "".join(f"// Unpinned (no version data was available), add with .package(url:, exact:): https://github.com/{n}.git\n" for n in loose)
    t = (f"// swift-tools-version:5.9\nimport PackageDescription\n\n{c}let package = Package(\n    name: \"{slug}\",\n"
         f"    dependencies: [\n{deps}    ],\n    targets: [\n        .target(name: \"{target}\"),\n    ]\n)\n")
    return {"Package.swift": t}


def erlang_build(slug, pkgs):
    pinned = [p for p in _by_name(pkgs) if p.version]
    loose = [p.name for p in _by_name(pkgs) if not p.version]
    t = "{erl_opts, [debug_info]}.\n"
    if loose: t += "".join(f"% Unpinned (no version data was available): {n}\n" for n in loose)
    t += "{deps, [\n" + ",\n".join(f'    {{{p.name}, "{p.version}"}}' for p in pinned) + ("\n" if pinned else "") + "]}.\n"
    return {"rebar.config": t}


_GI_COMMON = "# editors and OS\n.idea/\n.vscode/\n*.swp\n.DS_Store\n\n# secrets\n.env\n.env.*\n"
GI = {
    "python": "__pycache__/\n*.py[cod]\n.venv/\nvenv/\n*.egg-info/\ndist/\nbuild/\n.pytest_cache/\n.mypy_cache/\n.ruff_cache/\n",
    "javascript": "node_modules/\ndist/\nbuild/\ncoverage/\n*.log\n.npm/\n",
    "go": "/bin/\n/vendor/\n*.test\n*.out\n",
    "rust": "/target/\n",
    "java": "target/\n*.class\n*.jar\n*.war\n.classpath\n.project\n.settings/\n",
    "php": "/vendor/\n.phpunit.result.cache\n",
    "ruby": ".bundle/\nvendor/bundle/\n*.gem\n/log/\n/tmp/\n",
    "dotnet": "bin/\nobj/\n*.user\n.vs/\n",
    "dart": ".dart_tool/\n.packages\nbuild/\n",
    "swift": ".build/\n.swiftpm/\n*.xcodeproj/\nDerivedData/\n",
    "erlang": "_build/\n*.beam\nerl_crash.dump\nrebar3.crashdump\n",
}

LANGUAGES: dict[str, Lang] = {l.key: l for l in (
    Lang("python", "Python", "PyPI", "requirements.txt", py_build, GI["python"],
         "python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt", "any supported Python 3"),
    Lang("javascript", "JavaScript / TypeScript (npm)", "npm", "package.json", js_build, GI["javascript"], "npm install",
         "any supported Node.js"),
    Lang("java", "Java (Maven)", "Maven", "pom.xml", java_build, GI["java"], "mvn -q dependency:resolve", "Java 17 (maven.compiler.release)"),
    Lang("go", "Go", "Go", "go.mod", go_build, GI["go"], "go mod tidy", "Go 1.22 (the go directive)"),
    Lang("rust", "Rust (Cargo)", "crates.io", "Cargo.toml", rust_build, GI["rust"], "cargo build", "edition 2021",
         "Cargo needs a source file before it builds: create src/lib.rs (a library) or src/main.rs (a program)."),
    Lang("php", "PHP (Composer)", "Packagist", "composer.json", php_build, GI["php"], "composer install", "PHP 8.1 or newer"),
    Lang("ruby", "Ruby (Bundler)", "RubyGems", "Gemfile", ruby_build, GI["ruby"], "bundle install", "any supported Ruby"),
    Lang("dotnet", ".NET (NuGet)", "NuGet", "{name}.csproj", dotnet_build, GI["dotnet"], "dotnet restore", "net8.0 target framework"),
    Lang("dart", "Dart (pub)", "Pub", "pubspec.yaml", dart_build, GI["dart"], "dart pub get", "Dart SDK 3.x"),
    Lang("swift", "Swift (SwiftPM)", "SwiftURL", "Package.swift", swift_build, GI["swift"], "swift build", "swift-tools-version 5.9",
         "Package names are GitHub owner/repository. Add each package's product to your target's dependencies "
         "(.product(name:package:)); Arachne cannot know product names. Create Sources/<Target>/ with a .swift file for the target named in Package.swift before `swift build`."),
    Lang("erlang", "Erlang (rebar3)", "Hex", "rebar.config", erlang_build, GI["erlang"], "rebar3 compile", "rebar3 with Hex packages",
         "Only Erlang's rebar.config is generated; an Elixir project (mix.exs) is not covered."),
)}
LANGUAGES = {k: LANGUAGES[k] for k in sorted(LANGUAGES)}


def supported() -> list[dict]:
    return [{"language": l.key, "label": l.label, "manifest": l.manifest.replace("{name}", "<project-name>"),
             "name_format": NAME_HELP[l.eco]} for l in LANGUAGES.values()]


def unsupported(language) -> ScaffoldError:
    names = ", ".join(LANGUAGES)
    shown = str(language)[:40] if isinstance(language, str) else "that value"
    return ScaffoldError("language_not_supported", f"Language not supported yet: '{shown}'. Supported languages: {names}.",
                         "language", supported=list(LANGUAGES))


# ---------------------------------------------------------------- README
def _readme(lang: Lang, slug: str, pkgs: list[Pkg], files: list[str], notes: list[str]) -> str:
    L = [f"# {slug}\n", f"Basic {lang.label} project setup generated by Arachne. It holds the dependency manifest, this "
         "file and a .gitignore only: there is no application code.\n", "## Packages\n"]
    if pkgs:
        L += ["| Package | Version | Why |", "|---|---|---|"]
        L += [f"| `{p.name}` | {('`' + p.version + '`') if p.version else 'unpinned'} | {p.why} |" for p in _by_name(pkgs)]
        L.append("")
    else:
        L += ["No packages were requested.\n"]
    L += ["## Notes\n"] + [f"- {n}" for n in notes] + [""]
    L += ["## Getting started\n", "```bash", lang.install, "```\n",
          f"The manifest assumes {lang.toolchain}; change it to match your toolchain.\n", "## Files\n"]
    L += [f"- `{f}`" for f in files] + [""]
    return "\n".join(L)


GENERAL_NOTES = [
    "Advisories change after this file was generated. Re-check the pins regularly, or connect the repository to Arachne to keep them fixed.",
]
CHECKED_NOTE = "Pins were checked against the advisory data known to Arachne when the file was generated; that is not a guarantee a package is free of vulnerabilities."


def plan(language, packages, project_name=None, *, registry=None, vulns=None, now: dt.datetime | None = None) -> Plan:
    lang = LANGUAGES.get(language) if isinstance(language, str) else None
    if lang is None: raise unsupported(language)
    if not isinstance(packages, list): raise ScaffoldError("invalid_packages", "packages must be a list.", "packages")
    if len(packages) > MAX_PACKAGES:
        raise ScaffoldError("too_many_packages", f"At most {MAX_PACKAGES} packages per project.", "packages")
    if project_name is not None and not isinstance(project_name, str):
        raise ScaffoldError("invalid_project_name", "project_name must be text.", "project_name")
    if project_name and len(project_name) > MAX_PROJECT_NAME:
        raise ScaffoldError("invalid_project_name", f"project_name is longer than {MAX_PROJECT_NAME} characters.", "project_name")
    slug = slugify(project_name)
    items, seen = [], set()
    for i, p in enumerate(packages):
        if isinstance(p, str): p = {"name": p}
        if not isinstance(p, dict): raise ScaffoldError("invalid_package", f"packages[{i}] must be an object with a name.", "packages")
        name = check_name(lang.eco, p.get("name"), i)
        key = _norm(lang.eco, name)
        if key in seen: raise ScaffoldError("duplicate_package", f"'{name}' is listed more than once.", "packages")
        seen.add(key)
        items.append((name, check_version(lang.eco, p.get("version"), name)))
    items.sort(key=lambda t: t[0].lower())
    pins = build_pins(lang.eco, items, registry, vulns, now or dt.datetime.now(dt.timezone.utc))
    notes = []
    if any(not p.version for p in pins): notes.append("Some packages are left unpinned (see the table): no version could be chosen safely. Pin them before you ship.")
    if any(p.version and "Warning:" in p.why for p in pins): notes.append("A version you chose is affected by a known advisory (see the table).")
    if lang.notes: notes.append(lang.notes)
    if any(p.checked for p in pins): notes.append(CHECKED_NOTE)
    notes += GENERAL_NOTES
    files = lang.build(slug, pins)
    files[".gitignore"] = lang.gitignore + "\n" + _GI_COMMON
    names = sorted(files) + ["README.md"]
    files["README.md"] = _readme(lang, slug, pins, sorted(names), notes)
    return Plan(lang.key, slug, dict(sorted(files.items())), notes, pins, vulnerability_check(lang.eco, pins, vulns))


def scaffold(language, packages, project_name=None, **kw) -> dict[str, str]:
    """{path: text}. Keyword arguments `registry`, `vulns`, `now` as in `plan`; without them nothing is resolved."""
    return plan(language, packages, project_name, **kw).files


def to_zip(p: Plan) -> bytes:
    """Deterministic zip (fixed timestamps, sorted order) with every file under `<project>/`."""
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, text in sorted(p.files.items()):
            zi = zipfile.ZipInfo(f"{p.project}/{path}", (1980, 1, 1, 0, 0, 0))
            zi.compress_type, zi.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            z.writestr(zi, text.encode("utf-8"))
    return buf.getvalue()
