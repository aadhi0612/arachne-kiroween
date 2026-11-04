# Lessons learned
- Matcher bug found while building the golden set: an explicit `versions` list in an OSV record must not shadow range events (it hid fixed versions). Fixed; golden set cross-check now guards it.
- A curator assertion disagreed with live data for path-to-regexp and was dropped (see golden_rejects.json) instead of being forced into the set.
