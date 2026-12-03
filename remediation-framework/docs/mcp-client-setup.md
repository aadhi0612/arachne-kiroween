# Connecting your own MCP client

The MCP server speaks Streamable HTTP (JSON-RPC over `POST`) at:

```
POST <MCP_PUBLIC_URL>/mcp
Authorization: Bearer <access token>
Content-Type: application/json
```

Any MCP client that can send a bearer header to a remote HTTP server can use it. Configure the server URL as
`<MCP_PUBLIC_URL>/mcp` (for example `https://mcp.example.com/mcp`) and add the `Authorization` header (in most clients this is a "headers" setting on a
remote/HTTP server entry).

On the AWS deployment (infra/mvp: one Lambda behind CloudFront, `MCP_PUBLIC_URL=<site>/mcp`) the MCP server shares
the site's hostname and its endpoint is simply `<site>/mcp` (e.g. `https://kiroween.withaadhi.com/mcp`), which is also
its OAuth resource identifier; `<site>/mcp/mcp` is routed there too.

## Kiro CLI and Kiro IDE

Create a token in the app (Dashboard > MCP access tokens), export it as `ARACHNE_TOKEN`, then add this to
`~/.kiro/settings/mcp.json` (or `.kiro/settings/mcp.json` for one project):

```json
{
  "mcpServers": {
    "arachne": {
      "url": "https://kiroween.withaadhi.com/mcp",
      "headers": { "Authorization": "Bearer ${ARACHNE_TOKEN}" }
    }
  }
}
```

`kiro-cli mcp add` has no header option, so edit the file. Check with `kiro-cli mcp list`, then `/mcp` inside
`kiro-cli chat`. In the IDE, approve `ARACHNE_TOKEN` when asked.

## Personal access token (recommended)

Most MCP clients take a static bearer token in a JSON config, so this is the usual way to connect.

1. Sign in to the web app and go to the dashboard's **MCP access tokens** section.
2. Enter a label (for example the client's name) and click **Create token**.
3. Copy the token (`arpat_...`) right away. It is shown once and cannot be retrieved again. Only its hash is stored.
4. Add it to your MCP client's remote/HTTP server entry as an `Authorization` header. A generic example:

```json
{
  "url": "<MCP_PUBLIC_URL>/mcp",
  "headers": { "Authorization": "Bearer arpat_..." }
}
```

The exact shape of the config file depends on the client; look for the place where it lets you set headers on a
remote MCP server.

What the token can do:

- It acts as you, in the organisation it was created in (your personal one by default).
- Its permissions are your **current** role there, checked on every request. If your role changes or you are removed,
  the token follows at once, with no need to reissue it.
- It does not expire. Revoke it from the same dashboard section when you stop using it or think it has leaked. A
  revoked token gets `401` immediately. The list shows when each token was last used.
- Treat it like a password. Do not commit it. The `arpat_` prefix exists so that secret scanners can spot one.
- Tokens are managed only from a signed-in browser session. A token cannot create other tokens.
- You can have up to 25 active tokens.

## OAuth / JWT access token

Clients that support OAuth can use an access token instead. There is no anonymous access. The token is a JWT issued
by the platform's OIDC issuer (`OIDC_ISSUER`) with:

| claim | value |
|---|---|
| `aud` | the MCP resource (`MCP_AUDIENCE`). Tokens for the web Workbench API are refused. |
| `tenant_id` | the organisation you act in. You must be a member of it. |
| `account_id` | your account id (UUID). Tokens without it are refused (`401`). |
| `scope` | any of `mcp:advisories.read`, `mcp:repos.read`, `mcp:fix.submit`, `mcp:pr.open` |
| `exp` | expiry. Expired tokens get `401`, so mint a new one. |

Scope is necessary but not sufficient. Your role in the organisation still applies: a viewer cannot use `fix_submit`
or `pr_open` even with those scopes. Clients that do OAuth discovery can read
`GET /.well-known/oauth-protected-resource`. A `401` response carries
`WWW-Authenticate: Bearer error=..., resource_metadata=...`.

## Tools

| tool | scope | cost |
|---|---|---|
| `advisories_latest {since_cursor?, ecosystem?, limit?}` | advisories.read | free |
| `advisories_search {query? (CVE/GHSA/OSV id) \| ecosystem+package, version?, limit?, cursor?}` | advisories.read | free |
| `advisory_explain {advisory_id, project_id?}` | advisories.read | free |
| `repos_affected {project_id?, kev_only?, limit? (1-5 projects), cursor?}` | repos.read | free |
| `propose_version {project_id, package}` | repos.read | free |
| `job_status {job_id}` | repos.read | free |
| `fix_submit {project_id, idempotency_key (8-128 chars)}` | fix.submit | reserves 1 use |
| `pr_open {job_id}` | pr.open | 1 PR = 1 use (needs a verified job; review and merge on the git platform) |

The free plan includes 3 uses a month. A fix job that does not end in a PR gives its use back. When the allowance is
used up, `fix_submit` returns a tool error with the same body as the web app's `402`:

```json
{"error": "quota_exhausted", "resets_at": "2026-12-01T00:00:00+00:00", "options": ["upgrade", "request_more", "wait"]}
```

Other errors are also tool results with `isError: true` and a JSON body `{"error": <code>}`. The codes are
`not_found` (which also covers anything outside your organisation), `not_approved`, `invalid_argument`,
`rate_limited` (with `retry_after_seconds`), `org_frozen`, `not_a_member` and `payments_not_enabled`.

Rate limits are 60 requests a minute per person (all of your tokens share the bucket) and 10 action calls
(`fix_submit` + `pr_open`) an hour.
Before any token check, each source IP is limited to 120 requests a minute, and 30 failed authentications within
5 minutes lock that IP out for the rest of the window (HTTP 429 with `Retry-After`). Request bodies over 256 KiB
(server setting `MCP_MAX_BODY_BYTES`) are refused with HTTP 413.

## Try it with curl

```sh
MCP=<MCP_PUBLIC_URL>/mcp; H="Authorization: Bearer $TOKEN"   # an arpat_ token or an OAuth access token
curl -s $MCP -H "$H" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
curl -s $MCP -H "$H" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
curl -s $MCP -H "$H" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
  "params":{"name":"advisories_search","arguments":{"ecosystem":"PyPI","package":"requests","version":"2.19.0"}}}'
curl -s $MCP -H "$H" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":4,"method":"tools/call",
  "params":{"name":"fix_submit","arguments":{"project_id":"<uuid>","idempotency_key":"my-fix-0001"}}}'
```

Tool output is a JSON document in `result.content[0].text`.
