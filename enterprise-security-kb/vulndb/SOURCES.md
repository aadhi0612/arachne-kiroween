# Data sources and licences

| Source | Licence | Used? |
|---|---|---|
| GitHub Advisory Database (via OSV) | CC-BY-4.0 | yes (golden set); attribution kept in `_meta` and per record |
| PyPA advisory-database | CC-BY-4.0 | provider slot, not bulk-loaded in Phase 1 |
| RustSec | CC0-1.0 | stub only |
| FriendsOfPHP security-advisories | public domain | stub only |
| Chainguard advisories | CC-BY-NC-ND | EXCLUDED (store refuses source `chainguard`) |
| Ubuntu CVE tracker | CC-BY-SA | EXCLUDED (store refuses source `ubuntu`) |
| CISA KEV | US-gov public domain | `kev.csv` sample rows only |
| FIRST EPSS | free to use w/ attribution | `epss.csv` sample rows only |
| `fixtures/*.json` | project-owned, licence `fixture` | fictional packages used by seeded repos |

KEV/EPSS rows in this repo are SAMPLES, not a refreshed feed.
`golden_rejects.json` lists curator assertions that the live cross-check disagreed with; they were dropped.
