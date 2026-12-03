"""The shipped Kiro assets must match the real MCP server and work on any clone."""
import json
import re
from pathlib import Path

from remediation.mcp.server import TOOLS

ROOT = Path(__file__).resolve().parents[2]
ASSETS = [*ROOT.glob(".kiro/**/*.json"), *ROOT.glob("powers/**/*.json"), *ROOT.glob("powers/**/*.md")]


def test_json_assets_parse():
    assert ASSETS
    for p in ASSETS:
        if p.suffix == ".json":
            json.loads(p.read_text())


def test_no_secrets_or_machine_paths():
    for p in ASSETS:
        text = p.read_text()
        assert "/home/" not in text, p
        assert not re.search(r"arpat_[A-Za-z0-9_-]{20,}", text), p


def test_tool_names_exist_in_server():
    agent = json.loads((ROOT / ".kiro/agents/arachne-remediator.json").read_text())
    named = {t.split("/")[1] for t in agent["allowedTools"] if t.startswith("@arachne/")}
    for p in ROOT.glob("powers/arachne/skills/*/SKILL.md"):
        named |= set(re.findall(r"`([a-z]+_[a-z_]+)`", p.read_text())) - {"project_id", "job_id", "next_cursor", "idempotency_key"}
    assert named <= set(TOOLS), named - set(TOOLS)


def test_agent_preapproves_only_read_tools():
    agent = json.loads((ROOT / ".kiro/agents/arachne-remediator.json").read_text())
    for t in agent["allowedTools"]:
        if t.startswith("@arachne/"):
            assert TOOLS[t.split("/")[1]]["readOnly"], t


def test_dependency_guard_matches_manifests_only():
    hook = json.loads((ROOT / ".kiro/hooks/arachne-dependency-guard.json").read_text())["hooks"][0]
    rx = re.compile(hook["matcher"])
    for yes in ("requirements.txt", "app/requirements-dev.txt", "frontend/package.json", "go.mod"):
        assert rx.search(yes), yes
    for no in ("package-lock.json", "src/main.py", "notes.txt"):
        assert not rx.search(no), no
