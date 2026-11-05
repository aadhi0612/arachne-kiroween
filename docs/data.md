# Vulnerability data and licences

Matching is **ecosystem + package name** (PyPI names PEP 503-normalised), never CPE. Golden set: 45 records from the GitHub Advisory Database
(CC-BY-4.0) fetched through OSV and stored with attribution. Each row is a curator assertion (version, CVE, expected fixed version) that was
cross-checked against the live record *with this repo's own matcher*; 5 disagreeing rows were dropped (`golden_rejects.json`), and the cross-check
exposed a real matcher bug (fixed, regression-tested). **This is cross-checked, not human-reviewed** - treat it as such. Chainguard (CC-BY-NC-ND)
and Ubuntu (CC-BY-SA) are refused by the store. KEV/EPSS are separate join tables refreshed from the real CISA and FIRST feeds by `remediation sync` (see [sync](sync.md)).
Beyond the golden set, synced OSV/GHSA shards are loaded via `VulnStore.load(kb, synced_dir=...)` with a default-deny licence filter. Providers are pluggable; `OSVLiveProvider` (optional, `OSV_LIVE=1`) admits only GHSA ids.
