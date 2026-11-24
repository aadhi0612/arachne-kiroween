"""AWS Lambda entrypoint for the HTTP side (container image: docker/Dockerfile.lambda; infra/mvp/lambda.tf).

`handler(event, context)` takes API Gateway HTTP API events (payload format 2.0) through Mangum into ONE ASGI app:

  /mcp, /mcp/<path>                         -> the MCP server (`/mcp/<path>` has the `/mcp` prefix stripped, so
  /.well-known/oauth-protected-resource/mcp     MCP_PUBLIC_URL=<site>/mcp gives `<site>/mcp/.well-known/...` metadata)
  everything else                           -> the Workbench API + UI (`/`, `/app`, `/static`, `/auth`, `/v1`, `/api`,
                                               `/webhooks`, `/healthz`, `/readyz`, `/.well-known/...`)

Both apps are built over ONE Service (one store, one secret provider) by the same bootstrap the containers use.

Cold start: everything is built at IMPORT, i.e. once per Lambda execution environment during the init phase, and
reused by every warm invocation; the handler body only translates the event. Nothing reconnects per request.

Behind CloudFront: API Gateway sees CloudFront's edge as the client, so the per-IP limiters (`/auth`, MCP pre-auth)
would lump every user together. CloudFront adds a secret `x-origin-verify` header (ORIGIN_VERIFY_SECRET_NAME, read
from the secret store); a request with the right value has its client address taken from `x-viewer-ip`, which a
CloudFront Function on every API behaviour overwrites with the connecting viewer's address (infra/mvp/cloudfront.tf),
so a client cannot choose it; and a request without it (someone reaching API Gateway around CloudFront) is refused
with 403 before it reaches either app. PROFILE=prod refuses to start without the secret.
"""
from __future__ import annotations

import hmac
import ipaddress
import os

from mangum import Mangum
from starlette.responses import JSONResponse

WELL_KNOWN = "/.well-known/oauth-protected-resource"
ORIGIN_HEADER = b"x-origin-verify"
VIEWER_HEADER = b"x-viewer-ip"   # set by the CloudFront viewer-request function


def mcp_path(path: str) -> str | None:
    """The MCP app's path for a request path, or None when the request belongs to the Workbench app."""
    if path == "/mcp":
        return "/mcp"
    if path == WELL_KNOWN + "/mcp":          # RFC 9728 location of the metadata for resource <site>/mcp
        return WELL_KNOWN
    if path.startswith("/mcp/"):
        return path[len("/mcp"):]
    return None


def viewer_ip(value: str) -> str | None:
    """The viewer address CloudFront's function wrote; None when it is not an IP address."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


class Router:
    """Path dispatch between the two apps, plus the CloudFront origin check when `origin_secret` is set."""

    def __init__(self, api, mcp, origin_secret: str | None = None):
        self.api, self.mcp = api, mcp
        self.secret = origin_secret.encode() if origin_secret else None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.api(scope, receive, send)
        if self.secret is not None:
            headers = scope.get("headers") or []
            given = next((v for k, v in headers if k == ORIGIN_HEADER), b"")
            if not hmac.compare_digest(given, self.secret):
                return await JSONResponse({"error": "forbidden"}, 403)(scope, receive, send)
            scope = dict(scope, headers=[(k, v) for k, v in headers if k != ORIGIN_HEADER])   # never seen by the apps
            viewer = next((v for k, v in headers if k == VIEWER_HEADER), None)
            ip = viewer_ip(viewer.decode("latin-1")) if viewer else None
            if ip:
                scope["client"] = (ip, 0)
        target = mcp_path(scope["path"])
        if target is None:
            return await self.api(scope, receive, send)
        scope = dict(scope, path=target, raw_path=target.encode())
        return await self.mcp(scope, receive, send)


def build_asgi(env=os.environ) -> Router:
    """Both apps over one Service, as bootstrap builds them, behind the Router."""
    from .bootstrap import api_app, build_service, mcp_app
    from .metering import is_prod
    name = env.get("ORIGIN_VERIFY_SECRET_NAME")
    if not name and is_prod(env):
        from .billing import ConfigError
        raise ConfigError("PROFILE=prod needs ORIGIN_VERIFY_SECRET_NAME (the CloudFront origin header secret)")
    if env.get("WORKSPACE_ROOT"):          # Lambda's /tmp starts empty in every new execution environment
        os.makedirs(env["WORKSPACE_ROOT"], exist_ok=True)
    svc = build_service(env)
    secret = svc.secrets.get(name).strip() if name else None
    if name and not secret:
        from .billing import ConfigError
        raise ConfigError(f"origin verify secret {name!r} is empty")
    if env.get("SCAN_FUNCTION_NAME"):       # scans run as an asynchronous invocation of this same function
        import json
        from .aws import client
        fn, lam = env["SCAN_FUNCTION_NAME"], client("lambda")
        svc.scan_launcher = lambda t, p: lam.invoke(FunctionName=fn, InvocationType="Event",
                                                    Payload=json.dumps({"arachne_scan": {"tenant": t, "project": p}}).encode())
    global SERVICE
    SERVICE = svc
    return Router(api_app(svc), mcp_app(svc), secret)


SERVICE = None
app = build_asgi()
_mangum = Mangum(app, lifespan="off")


def handler(event, context):
    """HTTP events go through Mangum; an {"arachne_scan": {tenant, project}} event (sent by Service.start_scan) runs that scan."""
    job = event.get("arachne_scan") if isinstance(event, dict) else None
    if job:
        SERVICE.run_scan(str(job["tenant"]), str(job["project"]))
        return {"ok": True}
    return _mangum(event, context)
