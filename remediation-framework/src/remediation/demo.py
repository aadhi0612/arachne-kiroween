"""One-command local demo: runs the full pipeline over every seeded repo with the mock LLM. No cloud, no DB."""
from __future__ import annotations
import pathlib
from .pipeline import Ctx, Strategy, run
from .registry import MirrorMetaClient
from .agents.llm import MockLLM
from .mirror import Mirror
from .vulndb.store import VulnStore
from .evidence import render_markdown


def main():
    root = pathlib.Path(__file__).resolve().parents[3]
    kb, fx = root / "enterprise-security-kb", root / "remediation-framework/fixtures"
    out = root / ".work/demo"; out.mkdir(parents=True, exist_ok=True)
    store = VulnStore.load(kb / "vulndb")
    print(f"{'repo':18} {'outcome':18} confidence")
    with Mirror(fx / "packages") as m:
        for repo in sorted(p.name for p in (fx / "repos").iterdir()):
            # majors stay un-approved so the demo shows the human gate; approve in the Workbench/compose stack
            ctx = Ctx(store, MirrorMetaClient(m.url), m.url, kb / "packs", MockLLM())
            ev = run(fx / "repos" / repo, ctx, Strategy("resolver_agent", True))
            (out / f"{repo}.md").write_text(render_markdown(ev, repo))
            print(f"{repo:18} {ev['outcome']:18} {ev.get('confidence')}")
    print(f"\nEvidence bundles: {out}")


if __name__ == "__main__":
    main()
