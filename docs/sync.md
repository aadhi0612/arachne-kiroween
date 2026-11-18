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

## Advisory feed, every 6 hours (no redeploy)
The deployed app used to know only the advisories bundled in the image. The worker unit **`advisory_sync`** (EventBridge Scheduler `rate(6 hours)`, `infra/mvp/worker.tf`) now publishes OSV (per ecosystem `all.zip`, licence-filtered like the CI path), CISA KEV, EPSS and a small news shard (CISA KEV additions and the CISA advisories RSS) to the private S3 bucket `ADVISORY_BUCKET` (`infra/mvp/advisories.tf`):

```
manifest.json                              version, fetched_at, counts, per-source status; sha256 + ETag per shard
versions/<version>/osv/<Eco>.jsonl.gz      admitted OSV records
versions/<version>/kev.json.gz  epss.json.gz  news.json.gz
```
- **Write order**: every changed shard first, `manifest.json` LAST. A sync that dies half-way leaves the previous manifest (and so the previous complete feed) visible; its orphan shards expire.
- **ETag skip**: each source is fetched with `If-None-Match` from the ETag stored in the manifest; a 304 costs nothing and the shard is copied forward server-side, so every version prefix is self-contained and the 14-day lifecycle expiry (`versions/` only) never removes a shard a live manifest names.
- **Partial failure**: one failing source (HTTP error, empty or less-than-half-size shard, no time left) keeps its last good shard, is recorded under `status` in the manifest and does not stop the others. If no source could be checked at all, no manifest is written and the unit fails.
- **News** (`sync/news_feed.py`, shard `news`): CISA KEV JSON (<=40 entries added in the last 60 days, top-12 vendors by entries added in the last 30 days) and the CISA advisories RSS (<=20 newest; parsed with defusedxml, DTD/entities refused, size capped; only `https://www.cisa.gov/` links kept). Headline fields only (no descriptions), lengths capped. Each upstream uses its own ETag; if one fails or is unchanged its part is reused from the previous shard, and a news failure never blocks the OSV/KEV/EPSS shards (nor the reverse). Served through `/api/public/threats` as `news` (null when absent). Source: CISA, public domain.
- **Runtime**: with `ADVISORY_BUCKET` set, `VulnStore` loads the synced shards on top of the bundled set (synced wins by advisory id; bundled stays as fallback), keeps them in memory, re-checks only `manifest.json` every `ADVISORY_REFRESH_SECONDS` (default 3600) and reloads shards only when `version` changed. A refresh error (S3 down, bad sha256, bad manifest) keeps the last loaded data and retries after 60 s. The first lookup after a cold start loads the shards. EPSS scores are kept only for CVEs present in the loaded advisories.
- **UI**: `/readyz` carries `feed` (`enabled`, `fetched_at`, `version`, `counts`, `error`); the app banner reads "Advisory feed: last updated 3 hours ago" (warning style after 48 h), and "using the built-in advisory set" only while no feed has been published.
- Config: worker `ADVISORY_BUCKET`, optional `ADVISORY_ECOSYSTEMS` (comma list; default = the sync set); API `ADVISORY_BUCKET`, `ADVISORY_REFRESH_SECONDS`. Worker timeout 900 s and memory 2048 MB (`worker_timeout_seconds`, `worker_memory_mb`).
- Tests: fake S3 + mocked HTTP (`tests/test_advisory_feed.py`). Not yet run against real S3 or the real OSV bucket from Lambda.

## Not done / caveats
- The daily feed re-downloads each ecosystem's whole `all.zip` (no incremental path: Lambda has no persistent high-water mark); the worker has reserved concurrency 1, so the minutes-long run delays the 1-minute dispatch ticks queued behind it (they wait in Lambda's async queue up to 10 min).
- Full-data synced shards live in `SYNC_DATA_DIR` (not committed; npm/PyPI-scale sets are large) and are loaded fully into memory by `VulnStore`; no database-backed advisory store yet.
- The GraphQL ">" lower bound is treated as ">=" (may over-report one version). Maven/Go/etc. ecosystems are synced by default but only some are consumed by adapters.
- The sync workflow and PR step have never run on GitHub. GitHub rate-limit handling in the GraphQL path is the generic retry helper only.
