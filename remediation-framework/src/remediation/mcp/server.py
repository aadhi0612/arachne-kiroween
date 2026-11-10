"""MCP server (Streamable-HTTP JSON-RPC subset: initialize, tools/list, tools/call) with narrow tools.

Controls: OAuth bearer (audience = this MCP resource), per-tool scopes, read-only by default (write tools are
annotated and need their own scope), no token passthrough (tools call Service with the server's own
credentials), human-approved writes (open_pr requires an approval recorded via the Workbench), and every call
is appended to the DB audit log (hash-chained, immutable).
"""
from __future__ import annotations
import json, logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from .. import obs
from ..auth import AuthError, TokenValidator, bearer_from_header, protected_resource_metadata
from ..service import Service, NotApproved, NotFound
from ..metering.entitlements import Denied

log = logging.getLogger("remediation.mcp")
PROTOCOL = "2025-06-18"

TOOLS = {
    "find_affected": {"scope": "mcp:find_affected", "readOnly": True, "description": "List vulnerable dependencies in a project (ecosystem+name match; explicit no_fix_known state).",
                      "schema": {"type": "object", "properties": {"project_id": {"type": "string"}}, "required": ["project_id"]}},
    "propose_version": {"scope": "mcp:propose_version", "readOnly": True, "description": "Deterministic lowest-safe-version proposal for one package, with rejected candidates and reasons.",
                        "schema": {"type": "object", "properties": {"project_id": {"type": "string"}, "package": {"type": "string"}}, "required": ["project_id", "package"]}},
    "run_evidence": {"scope": "mcp:run_evidence", "readOnly": False, "description": "Enqueue a sandboxed remediation+validation job (writes only to the job queue, never to SCM) or fetch its evidence bundle.",
                     "schema": {"type": "object", "properties": {"project_id": {"type": "string"}, "idempotency_key": {"type": "string"}, "job_id": {"type": "string"}}}},
    "open_pr": {"scope": "mcp:open_pr", "readOnly": False, "description": "Open the PR for a VERIFIED job. Fails unless a human approved it in the Workbench.",
                "schema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}},
}


def create_app(svc: Service, validator: TokenValidator, resource: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz(): return {"status": "ok"}

    @app.get("/.well-known/oauth-protected-resource")
    def prm(): return protected_resource_metadata(resource, validator.issuer, sorted(t["scope"] for t in TOOLS.values()))

    @app.get("/metrics")
    def metrics(): return Response(obs.metrics_text(), media_type="text/plain; version=0.0.4")

    def err(id_, code, msg, status=200): return JSONResponse({"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": msg}}, status)

    @app.post("/mcp")
    async def mcp(request: Request):
        try:
            p = validator.validate(bearer_from_header(request.headers.get("authorization")))
        except AuthError as e:
            return JSONResponse({"error": e.error}, e.status, headers={"WWW-Authenticate": f'Bearer error="{e.error}", resource_metadata="{resource}/.well-known/oauth-protected-resource"'})
        obs.tenant_ctx.set(p.tenant)
        try: msg = await request.json()
        except Exception: return err(None, -32700, "parse error", 400)
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None and method and method.startswith("notifications/"): return Response(status_code=202)
        if method == "initialize":
            return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                                 "serverInfo": {"name": "remediation-mcp", "version": "1.0"}}})
        if method == "tools/list":
            tools = [{"name": n, "description": t["description"], "inputSchema": t["schema"],
                      "annotations": {"readOnlyHint": t["readOnly"], "destructiveHint": False}}
                     for n, t in TOOLS.items() if t["scope"] in p.scopes]
            return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            t = TOOLS.get(name)
            if not t: return err(mid, -32602, "unknown tool")
            if t["scope"] not in p.scopes:
                obs.MCP_CALLS.labels(name, "denied").inc()
                svc.db.audit(p.tenant, p.sub, "mcp.denied", name, {"needed": t["scope"]})
                return err(mid, -32001, f"insufficient_scope: {t['scope']}", 403)
            svc.db.audit(p.tenant, p.sub, "mcp.call", name, {"args": {k: v for k, v in args.items() if k != "token"}})
            try: out = _dispatch(svc, p, name, args)
            except Denied as e:
                obs.MCP_CALLS.labels(name, "denied").inc()
                return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": json.dumps(_denied(e))}]}})
            except NotApproved as e: obs.MCP_CALLS.labels(name, "not_approved").inc(); return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": f"not approved: {e}"}]}})
            except PermissionError:
                obs.MCP_CALLS.labels(name, "denied").inc()
                return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": json.dumps({"error": "account_required"})}]}})
            except (NotFound, KeyError) as e: return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": f"not found: {e}"}]}})
            except Exception:
                log.exception("tool failed"); obs.MCP_CALLS.labels(name, "error").inc()
                return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": "tool failed"}]}})
            obs.MCP_CALLS.labels(name, "ok").inc()
            return JSONResponse({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(out, default=str)}]}})
        return err(mid, -32601, "method not found")

    return app


def _denied(e: Denied) -> dict:
    d = e.decision
    out = {"error": d.code}
    if "resets_at" in d.detail: out["resets_at"] = d.detail["resets_at"].isoformat()
    if "options" in d.detail: out["options"] = list(d.detail["options"])
    return out


def _dispatch(svc: Service, p, name, a):
    if name == "find_affected": return svc.find_affected(p.tenant, a["project_id"])
    if name == "propose_version": return svc.propose_version(p.tenant, a["project_id"], a["package"])
    if name == "run_evidence":
        if a.get("job_id"):
            j = svc.q.get(p.tenant, a["job_id"])
            if not j: raise NotFound(a["job_id"])
            r = j["result"] or {}
            return {"status": j["status"], "outcome": j["outcome"], "evidence": {k: v for k, v in r.items() if k != "changed_files"}}
        jid, created = svc.submit(p.tenant, a["project_id"], p.sub, a["idempotency_key"], "resolver_agent", account_id=p.account_id)
        return {"job_id": jid, "created": created}
    if name == "open_pr":
        pr = svc.open_pr(p.tenant, a["job_id"], p.sub, account_id=p.account_id)      # approval + verified-only enforced inside
        return {"url": pr.url, "created": pr.created}
