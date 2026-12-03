---
name: triage-vulnerabilities
description: Find which dependencies in connected repositories are vulnerable and what to fix first. Read-only.
---
# Triage vulnerabilities
1. Call `repos_affected`. Follow `next_cursor` if present. Note each `project_id`.
2. Call `scan_report` with the `project_id` (not the repository name).
3. Report: CISA Known Exploited findings first, then Critical and High, grouped by folder.
4. For any advisory the developer asks about, call `advisory_explain`.
5. Say plainly if the report marks details as unavailable for a folder.
