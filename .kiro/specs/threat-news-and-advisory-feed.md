# Spec: Threat News, Public Threats Endpoint, and Advisory S3 Feed

> Written on 4 December 2026, after these features were built, to document them. It was not the plan they were built from.

## Overview

This spec covers the public threat-intelligence surface of Arachne: the unauthenticated `/api/public/threats` endpoint that feeds the landing page, the CISA KEV + advisories RSS news shard that is synced every 6 hours, and the S3 bucket that stores all advisory feed shards. Together these let the landing page show live security news (recent CVEs, top affected vendors, CISA advisory headlines) without exposing any per-tenant data.

---

## Requirements

### R1 — `GET /api/public/threats` endpoint

- Unauthenticated. Rate-limited at 60 requests/minute per IP (pre-auth bucket).
- Response memoised in-process for 300 seconds; `Cache-Control: public, max-age=300`.
- Reads from `VulnStore` — either the daily-synced S3 feed or the bundled advisory set baked into the image.
- `source` field: `"feed"` when the S3 feed is loaded, `"bundled"` otherwise. `fetched_at` is the ISO timestamp of the last feed load, or `null`.
- `counts` object: `total` (all advisories), `known_exploited` (KEV count), `epss_high` (EPSS ≥ 0.5 count), `epss_threshold` (0.5), `ecosystems` (per-ecosystem advisory count, sorted).
- `latest` array: up to 12 HIGH/CRITICAL advisories, KEV-first ordering, then newest-first by `modified`, then by `id`.
- Each item: `id`, `aliases` (CVE IDs only, max 3), `summary` (160-char cap, control-chars stripped, ellipsis on truncation), `severity` (uppercased), `ecosystem`, `packages` (max 3), `fixed` (first fixed version found, 64-char cap), `kev` (bool), `epss` (rounded to 4 dp), `modified` (date, 10 chars).
- `news` field: the CISA news slice from `news_feed.page_view()` when the news shard is loaded, `null` otherwise.
- Never exposes per-tenant data; strict field allowlist enforced before the response is built.

### R2 — CISA KEV news shard (`sync/news_feed.py`)

- **KEV source**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (public domain).
- **RSS source**: `https://www.cisa.gov/cybersecurity-advisories/all.xml` (public domain).
- Both sources use `If-None-Match` conditional GETs; 304 preserves the previous shard for that source (the other is never blanked by one source failing).
- If both sources return 304, `fetch_news()` returns `None` (no shard written, sync records "unchanged").
- If one source fails and the other is unchanged, raises `RuntimeError` (sync records failure, last good shard kept).
- **KEV parsing**: `kev_recent` — entries where `dateAdded` is within 60 days, up to 40 items, sorted newest-first then by CVE ID. `kev_vendors_30d` — top 12 vendors by entry count in the last 30 days.
- **RSS parsing**: `defusedxml` with `forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`. Up to 20 items, sorted newest-first by `pubDate`.
- Field allowlists enforced at parse AND at `sanitize()` on read: CVE regex `^CVE-\d{4}-\d{4,7}$`, date regex `^\d{4}-\d{2}-\d{2}$`, CISA-only URL validator (`https://www.cisa.gov/` prefix, no credentials, no port, scheme https), name cap 120, title cap 200, control-char stripping on all strings.
- `page_view()` returns the landing-page slice: `kev_recent[:12]`, `vendors[:12]`, `advisories[:8]`. Returns `null` when all three are empty.
- Output: gzip-compressed JSON (sorted keys, no spaces), stored as `news.json.gz` shard.

### R3 — Advisory S3 feed bucket (`infra/mvp/advisories.tf`)

- Private S3 bucket `{prefix}-{account_id}-advisories`. Public access block on all four dimensions. `BucketOwnerEnforced` ownership. AES256 SSE (public data; no KMS key grants needed).
- No bucket versioning (bucket has never had it; lifecycle rule expires objects outright without noncurrent versions).
- Lifecycle rule: expire all objects under `versions/` prefix after 14 days; abort incomplete multiparts after 2 days.
- TLS-only bucket policy: denies all `s3:*` actions on `aws:SecureTransport = false`.
- Split IAM: worker/dispatcher role gets `PutObject + GetObject + ListBucket` (write path). API Lambda role gets `GetObject + ListBucket` (read-only). Both are inline role policies.

### R4 — Advisory sync integration

- `sync/advisory_feed.py` includes the news shard (`news.json.gz`) in the 6-hour sync cycle.
- `advisory_sync` unit added to the EventBridge scheduler in `infra/mvp/worker.tf`.
- `vulndb/feed.py`: `AdvisoryFeed` gains `news_shard`; `VulnStore.news()` returns the stored news document. `VulnStore.feed_loaded()` returns last-load timestamp.
- `docs/sync.md` updated to document the news shard alongside OSV/GHSA/KEV/EPSS.

### R5 — Landing page integration

- Landing page `public/index.html` calls `/api/public/threats` on load and renders:
  - Aggregate counts (total advisories, KEV count, EPSS-high count).
  - Up to 12 latest HIGH/CRITICAL advisory cards.
  - CISA news section: up to 12 recent KEV additions, up to 12 top affected vendors (last 30 days), up to 8 CISA advisory headlines with links.
- Graceful degradation: if the endpoint returns an error or takes too long, the landing page shows its static fallback (no JS error).
- `how-it-works` docs page updated to describe the threat-news data flow.

---

## Completed tasks

- [x] `api/threats_routes.py`: `build_threats()` — advisory scan, KEV/EPSS join, severity filter, KEV-first sort, 12-item cap
- [x] `api/threats_routes.py`: `_summary()` — 160-char cap, control-char strip, ellipsis truncation
- [x] `api/threats_routes.py`: `_fixed()` — first fixed version from affected ranges
- [x] `api/threats_routes.py`: `_cves()` — CVE-prefixed IDs from id + aliases
- [x] `api/threats_routes.py`: `threats_router()` — FastAPI router with 300s in-process memo and thread lock
- [x] `api/threats_routes.py`: rate limiter (60 req/min per IP) on the public endpoint
- [x] `api/threats_routes.py`: `Cache-Control: public, max-age=300` header on responses
- [x] `api/threats_routes.py`: `news` field from `news_feed.page_view()` added to response
- [x] `vulndb/store.py`: `feed_loaded()` — returns ISO timestamp of last S3 feed load, or None
- [x] `vulndb/store.py`: `news()` — returns stored news document from the news shard
- [x] `vulndb/store.py`: `all_advisories()` — iterable over all loaded advisories for threats scan
- [x] `sync/news_feed.py`: `parse_kev()` — 60-day window, 40-item cap, vendor 30-day counter
- [x] `sync/news_feed.py`: `parse_rss()` — defusedxml parsing, 20-item cap, date/link/title allowlist
- [x] `sync/news_feed.py`: `cisa_link()` — URL validator (https://www.cisa.gov/ only, no credentials/port)
- [x] `sync/news_feed.py`: `sanitize()` — re-applies all allowlists on read; None when doc is not a news doc
- [x] `sync/news_feed.py`: `page_view()` — landing-page slice (12/12/8), None when empty
- [x] `sync/news_feed.py`: `fetch_news()` — conditional GET both sources, partial-failure preservation, gzip output
- [x] `sync/advisory_feed.py`: news shard (`news.json.gz`) added to 6-hour sync cycle
- [x] `vulndb/feed.py`: `AdvisoryFeed.news_shard` field; loaded alongside OSV shards
- [x] `infra/mvp/advisories.tf`: S3 advisory bucket — public access block, SSE, TLS policy, lifecycle rule
- [x] `infra/mvp/advisories.tf`: IAM split — write policy for dispatcher role, read-only for API role
- [x] `infra/mvp/worker.tf`: `advisory_sync` EventBridge scheduler unit (rate 6 hours)
- [x] `public/index.html`: "Threat news" section — advisory cards, KEV additions, vendor chart, CISA advisory links
- [x] `static/landing.css`: threat-news section layout styles
- [x] `docs/sync.md`: news shard and CISA news fetch documented
- [x] `docs/how-it-works/index.html`: threat-news data flow added
- [x] `test_public_threats.py`: unauthenticated endpoint, memoisation, CISA news shape, rate-limit, error fallback
- [x] `test_news_feed.py`: KEV parse, RSS parse, partial-failure preservation, sanitize, page_view, fetch_news
- [x] `test_advisory_feed.py`: news shard included in sync cycle, S3 reader timeout, refused-record filter

## Roadmap (not in this submission)

- [ ] Server-Sent Events (SSE) streaming so the landing page receives threat-news updates without polling
- [ ] Per-CVE detail page linking from landing advisory cards
- [ ] Vendor-trend chart (30-day history) using the `kev_vendors_30d` time series
- [ ] NVD CVSS v3 severity integration (currently EPSS-only for scoring)
