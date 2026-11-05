# Live vulnerability sync

`python -m remediation sync --source osv|ghsa|kev|epss|all` (also `make sync`). Secrets come only from the secret store (`SECRET_PROVIDER=file SECRETS_DIR=...` or AWS Secrets Manager); there is no env-var backend.

| Source | What it does | Verified how |
|---|---|---|
| **OSV API client** (`sync/osv_client.py`) | `POST /v1/query` (package{name,ecosystem,purl}, version, page_token), `POST /v1/querybatch` (chunks of <=1000, per-query next_page_token followed), `GET /v1/vulns/{id}`; HTTP/2 via `httpx[http2]` (h2 pinned) because HTTP/1.1 responses are capped at 32 MiB; experimental endpoints not used | Recorded real responses + mocked HTTP; paths/fields asserted against the committed swagger snapshot |
| **OSV bulk** (`sync/osv_bulk.py`) | Per-ecosystem `modified_id.csv` high-water mark; first run = `all.zip`, then only records modified since the mark; licence filter | Mocked bucket tests; **live run** against the real bucket for PyPI (full: 26,796 records fetched, 14,193 admitted; second run incremental, 0 fetched) |
| **GHSA GraphQL** (`sync/ghsa_graphql.py`) | `securityAdvisories(first, after, orderBy:{UPDATED_AT,DESC}, updatedSince)`, cursor paging, nested `vulnerabilities` paging, reviewed-only (`githubReviewedAt`), withdrawn removed; token = secret-store key `github_token` | Names verified against GitHub's published schema; unit tests use **synthetic** responses shaped from that schema; one read-only **live smoke run** with an operator-provided token succeeded (113 advisories updated in the previous 2 days fetched, 106 admitted, 7 withdrawn) |
| **GHSA git** (`sync/ghsa_git.py`) | No token: clones/fetches the public `github/advisory-database` repo (reviewed advisories), incremental by each record's `modified` | Tested against a local git repo; not run against github.com |
| **KEV** / **EPSS** (`sync/feeds.py`) | CISA KEV JSON and FIRST EPSS daily CSV, conditional requests + stored marks, refuse to overwrite with empty/garbled feeds. `kev.csv` is now the real catalogue (1,768 rows, catalog 2026.11.04); `epss.csv` holds EPSS only for CVEs present in the dataset | Recorded real samples + mocked HTTP; one live refresh performed |

## Licence filter
Default deny by OSV id prefix: admitted GHSA, PYSEC (CC-BY-4.0), RUSTSEC (CC0-1.0), GO (CC-BY-4.0). Refused: CGA (Chainguard, CC-BY-NC-ND), UBUNTU/USN (CC-BY-SA), and anything unreviewed (e.g. the MAL malware feed, DSA, RHSA, OSV-). Attribution is stored with each record. In the live PyPI run 11,986 `MAL-` and 12 `OSV-` records were refused.

## Scheduling and safety
- **CI cron** `.github/workflows/sync.yml` (every 6h): sync -> `scripts/build_golden.py` cross-check (fails the job and writes nothing if more golden rows disagree with upstream than the committed reject list) -> PR with the refreshed KEV/EPSS/golden snapshot only if it passed. The Actions token is written into a **file** secret store for the step; our code never reads it from an env var.
- **Worker job**: `SYNC_INTERVAL_HOURS=N` makes workers run the sync at most once per interval (Postgres advisory lock). Runs are stored in `sync_runs` and audited (`sync.ok` / `sync.failed`).
- **Safe degradation**: shards are replaced atomically and marks advance only after a durable merge; a failing source keeps last-good data, is recorded, and does not stop other sources. `/readyz` stays 200 and reports `data.stale` (default 48h, `SYNC_STALE_HOURS`); the Workbench shows a banner.
- **API drift watch** `.github/workflows/osv-api-drift.yml` (weekly + on PRs touching the client): `scripts/check_osv_swagger.py` compares the live swagger to `enterprise-security-kb/vulndb/osv_swagger.snapshot.json`; on drift it opens an issue and fails.

## Not done / caveats
- Full-data synced shards live in `SYNC_DATA_DIR` (not committed; npm/PyPI-scale sets are large) and are loaded fully into memory by `VulnStore`; no database-backed advisory store yet.
- The GraphQL ">" lower bound is treated as ">=" (may over-report one version). Maven/Go/etc. ecosystems are synced by default but only some are consumed by adapters.
- The sync workflow and PR step have never run on GitHub. GitHub rate-limit handling in the GraphQL path is the generic retry helper only.
