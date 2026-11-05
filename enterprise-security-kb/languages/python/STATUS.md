# python: Tier 1 (pip)

**Verification:** verified end to end

**What exists:** pip with pinned `requirements.txt`: clean-room venv reinstall from a hermetic PEP 503 mirror, pytest junit baseline/after, rescan of `pip list`, policy, major-bump gate, mock-LLM fixer. Golden: 22 cross-checked GHSA records. Seeded repos: py-yamlish, py-red-baseline, py-nofix.

**Not verified / not done:** Poetry/uv/hashes not implemented; the mirror serves fictional packages, not real PyPI; real-model fixer never run.
