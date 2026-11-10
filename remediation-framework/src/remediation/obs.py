"""Structured logging, Prometheus metrics, tracing hook (OpenTelemetry if configured, else a no-op)."""
from __future__ import annotations
import contextlib, contextvars, json, logging, sys, time, uuid
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
tenant_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("tenant", default="-")
REDACT = ("authorization", "token", "secret", "password", "api_key", "x-hub-signature")


class JsonFormatter(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        d = {"ts": round(r.created, 3), "level": r.levelname, "logger": r.name, "msg": r.getMessage(),
             "request_id": request_id.get(), "tenant": tenant_ctx.get()}
        for k, v in getattr(r, "extra_fields", {}).items():
            d[k] = "[redacted]" if any(x in k.lower() for x in REDACT) else v
        if r.exc_info: d["exc"] = self.formatException(r.exc_info)
        return json.dumps(d, default=str)


def setup_logging(level="INFO", stream=None):
    h = logging.StreamHandler(stream or sys.stdout); h.setFormatter(JsonFormatter())
    root = logging.getLogger(); root.handlers[:] = [h]; root.setLevel(level)


def log(logger: logging.Logger, level: int, msg: str, **fields):
    logger.log(level, msg, extra={"extra_fields": fields})


REGISTRY = CollectorRegistry()
HTTP_REQS = Counter("http_requests_total", "HTTP requests", ["route", "method", "status"], registry=REGISTRY)
HTTP_LAT = Histogram("http_request_seconds", "HTTP latency", ["route"], registry=REGISTRY)
JOBS = Counter("jobs_total", "Jobs finished", ["outcome"], registry=REGISTRY)
GATES = Counter("gate_results_total", "Gate results", ["gate", "status"], registry=REGISTRY)
GITHUB_RL = Counter("github_rate_limit_waits_total", "GitHub rate-limit backoffs", registry=REGISTRY)
GITHUB_304 = Counter("github_conditional_hits_total", "GitHub 304 responses served from cache", registry=REGISTRY)
MCP_CALLS = Counter("mcp_tool_calls_total", "MCP tool calls", ["tool", "result"], registry=REGISTRY)
USAGE_RESERVATIONS = Counter("usage_reservations_total", "Usage reservations", ["result"], registry=REGISTRY)
QUOTA_REFUSALS = Counter("quota_refusals_total", "Job submissions refused by entitlements", ["code"], registry=REGISTRY)
USAGE_LOST_CONSUME = Counter("usage_lost_consume_total", "Consumes that found their reservation already released", registry=REGISTRY)


def metrics_text() -> bytes: return generate_latest(REGISTRY)


@contextlib.contextmanager
def span(name: str, **attrs):
    """Tracing hook. Uses OpenTelemetry when a tracer provider is configured (OTEL_* env), otherwise just times."""
    try:
        from opentelemetry import trace
        cm = trace.get_tracer("remediation").start_as_current_span(name, attributes={k: str(v) for k, v in attrs.items()})
    except Exception:
        cm = contextlib.nullcontext()
    t = time.time()
    with cm:
        try: yield
        finally: logging.getLogger("remediation.trace").debug("span %s %.3fs", name, time.time() - t)


def new_request_id() -> str: return uuid.uuid4().hex[:16]
