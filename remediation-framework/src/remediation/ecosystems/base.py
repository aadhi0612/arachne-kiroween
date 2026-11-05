from __future__ import annotations
import re
from defusedxml import ElementTree as ET   # junit output is produced inside the sandbox: untrusted
from dataclasses import dataclass, field, asdict
from pathlib import Path


@dataclass
class Dep:
    name: str
    version: str
    ecosystem: str
    direct: bool = True
    source: str = ""     # file the declaration came from


@dataclass
class TestReport:
    __test__ = False
    ran: bool
    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    raw_tail: str = ""

    @property
    def total(self): return len(self.passed) + len(self.failed) + len(self.skipped)
    @property
    def green(self): return self.ran and self.total > 0 and not self.failed
    def to_dict(self): return asdict(self) | {"total": self.total, "green": self.green}


class Ecosystem:
    name = "base"
    maturity = "stable"            # stable | experimental | stub
    manifest_files: tuple[str, ...] = ()
    lock_note = ""
    pack_name = ""
    def missing_tool(self, sb=None) -> str | None:
        """Return a reason if a required binary is absent (gates then report UNVERIFIABLE)."""
        return None

    def detect(self, repo: Path) -> bool:
        return any((repo / f).exists() for f in self.manifest_files)

    def declared_deps(self, repo: Path) -> list[Dep]: raise NotImplementedError
    def apply_version(self, repo: Path, dep: Dep, new_version: str, sb, registry_env: dict) -> list[str]: raise NotImplementedError
    def clean_install(self, repo: Path, sb, registry_env: dict): raise NotImplementedError
    def installed_deps(self, repo: Path, sb) -> list[Dep]: raise NotImplementedError
    def build(self, repo: Path, sb): raise NotImplementedError
    def run_tests(self, repo: Path, sb) -> TestReport: raise NotImplementedError
    def test_files(self, repo: Path) -> list[str]: raise NotImplementedError


def parse_junit(xml_text: str) -> TestReport:
    root = ET.fromstring(xml_text)
    rep = TestReport(ran=True)
    for tc in root.iter("testcase"):
        n = f"{tc.get('classname','')}::{tc.get('name','')}"
        if tc.find("failure") is not None or tc.find("error") is not None: rep.failed.append(n)
        elif tc.find("skipped") is not None: rep.skipped.append(n)
        else: rep.passed.append(n)
    return rep


def parse_tap(text: str) -> TestReport:
    rep = TestReport(ran=True, raw_tail=text[-400:])
    for line in text.splitlines():
        m = re.match(r"^(not ok|ok) \d+ - (.*?)(\s+# (SKIP|skip|todo|TODO).*)?$", line)   # top-level only (no indent)
        if not m: continue
        name = m.group(2)
        if m.group(3): rep.skipped.append(name)
        elif m.group(1) == "ok": rep.passed.append(name)
        else: rep.failed.append(name)
    return rep


def parse_spec(text: str) -> TestReport:
    """node's `spec` reporter: top-level lines '✔ name (1.2ms)', '✖ name', '﹣ name' / '✔ name # SKIP'."""
    rep = TestReport(ran=True, raw_tail=text[-400:])
    for line in text.splitlines():
        m = re.match(r"^([✔✖﹣]) (.+?)(?: \([\d.]+ms\))?(?: # (SKIP|TODO).*)?$", line)
        if not m: continue
        {"✔": rep.passed, "✖": rep.failed, "﹣": rep.skipped}[m.group(1)].append(m.group(2))
    return rep
