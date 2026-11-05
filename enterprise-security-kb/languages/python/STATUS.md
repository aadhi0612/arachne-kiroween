# python: Tier 1 (pip); Poetry experimental

**Verified:** Real end-to-end on the external testbed (9 pip cases, real PyPI + live OSV): verified fixes, needs_approval, no_fix_available, test-deletion trap caught (failed), red baseline unverifiable; PR #1 opened.

**Not verified / not done:** Poetry: static planning only (poetry.lock parse, needs_approval proven); `poetry install` could not run because the fixture requires Python <3.13 and this host has 3.13. PyYAML 5.4 sdist does not build on 3.13.

See [docs/testbed.md](../../../docs/testbed.md) for the run, the table and the PR links.
